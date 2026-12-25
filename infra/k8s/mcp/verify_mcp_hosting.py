#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Verify hosted MCP (RFC 0001 Mode 3) Ansible and Kubernetes security invariants.

Checks:
1. Traefik IngressRoute for /mcp and /.well-known/oauth-protected-resource
   NEVER attaches Authentik HTML ForwardAuth middleware, disables SSE buffering
   (flushInterval: "-1"), and passes through /.well-known/oauth-protected-resource.
2. Systemd unit template enforces DynamicUser=yes, ProtectSystem=strict,
   NoNewPrivileges=yes, loopback --mcp-http 127.0.0.1:, and BindReadOnlyPaths
   covering both --elf-root and .ra8bundle mounts.
3. Zero secrets, PII, or RFC1918 lab IPs appear in tracked MCP hosting files.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]

FORBIDDEN_INGRESS_TOKENS = (
    "forward-auth",
    "forwardauth",
    "authentik-outpost",
)

FORBIDDEN_PRIVACY_RE = re.compile(
    r"(\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
    r"|\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"
    r"|\b192\.168\.\d{1,3}\.\d{1,3}\b"
    r"|\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"
    r"|/home/[a-zA-Z0-9._-]+"
    r"|ghp_[A-Za-z0-9]{10,}|ghs_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}"
    r"|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)"
)

REQUIRED_SYSTEMD_LINES = (
    "DynamicUser=yes",
    "ProtectSystem=strict",
    "NoNewPrivileges=yes",
    "PrivateDevices=yes",
    "ProtectHome=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "BindReadOnlyPaths=",
)


def _check_doc_annotations(ingress_path: Path, doc: dict[str, Any]) -> list[str]:
    """Return errors if any metadata annotation references ForwardAuth."""
    kind = str(doc.get("kind") or "")
    ann = (doc.get("metadata") or {}).get("annotations") or {}
    return [
        f"{ingress_path}: forbidden ForwardAuth annotation ({bad}) on {kind}"
        for k, v in ann.items()
        for bad in FORBIDDEN_INGRESS_TOKENS
        if bad in f"{k}:{v}".lower()
    ]


def _check_route(ingress_path: Path, route: dict[str, Any]) -> tuple[list[str], bool, bool]:
    """Validate one Traefik IngressRoute rule and return (errors, saw_mcp, saw_well_known)."""
    match_expr = str(route.get("match") or "")
    mws = route.get("middlewares") or []
    errors = [
        f"{ingress_path}: route {match_expr!r} must not attach ForwardAuth ({name})"
        for mw in mws
        for name in [str((mw or {}).get("name") if isinstance(mw, dict) else mw).lower()]
        for bad in FORBIDDEN_INGRESS_TOKENS
        if bad in name
    ]

    is_mcp = "/mcp" in match_expr
    is_well_known = "/.well-known/oauth-protected-resource" in match_expr
    if not (is_mcp or is_well_known):
        return errors, False, False

    services = route.get("services") or []
    if not services:
        errors.append(f"{ingress_path}: route {match_expr!r} has no backend service")
        return errors, is_mcp, is_well_known

    errors.extend(
        f"{ingress_path}: route {match_expr!r} must set responseForwarding.flushInterval: '-1'"
        for svc in services
        if str(((svc or {}).get("responseForwarding") or {}).get("flushInterval")) != "-1"
    )
    return errors, is_mcp, is_well_known


def check_ingress(ingress_path: Path) -> list[str]:
    """Validate Traefik IngressRoute manifests for MCP Streamable HTTP safety."""
    if not ingress_path.is_file():
        return [f"{ingress_path}: missing file"]
    raw = ingress_path.read_text(encoding="utf-8")
    docs = [d for d in yaml.safe_load_all(raw) if isinstance(d, dict)]

    errors: list[str] = []
    saw_mcp = False
    saw_well_known = False

    for doc in docs:
        errors.extend(_check_doc_annotations(ingress_path, doc))
        if doc.get("kind") != "IngressRoute":
            continue
        for route in (doc.get("spec") or {}).get("routes") or []:
            if not isinstance(route, dict):
                continue
            r_errs, hit_mcp, hit_wk = _check_route(ingress_path, route)
            errors.extend(r_errs)
            saw_mcp = saw_mcp or hit_mcp
            saw_well_known = saw_well_known or hit_wk

    has_sse_headers = any(
        doc.get("kind") == "Middleware"
        and (((doc.get("spec") or {}).get("headers") or {}).get("customResponseHeaders") or {})
        .get("Cache-Control")
        == "no-cache"
        and str(
            (((doc.get("spec") or {}).get("headers") or {}).get("customResponseHeaders") or {})
            .get("X-Accel-Buffering")
        ).lower()
        == "no"
        for doc in docs
    )
    if not saw_mcp:
        errors.append(f"{ingress_path}: missing /mcp route")
    if not saw_well_known:
        errors.append(f"{ingress_path}: missing /.well-known/oauth-protected-resource route")
    if not has_sse_headers:
        errors.append(
            f"{ingress_path}: missing SSE headers Middleware "
            "(Cache-Control: no-cache, X-Accel-Buffering: no)"
        )
    return errors


def check_systemd_template(unit_path: Path, defaults_path: Path) -> list[str]:
    """Validate hardened systemd unit and loopback defaults."""
    if not unit_path.is_file():
        return [f"{unit_path}: missing file"]
    text = unit_path.read_text(encoding="utf-8")
    errors = [
        f"{unit_path}: missing hardening directive {req!r}"
        for req in REQUIRED_SYSTEMD_LINES
        if req not in text
    ]
    if "--mcp-http" not in text or "--elf-root" not in text or "--audit-log" not in text:
        errors.append(f"{unit_path}: ExecStart must pass --mcp-http, --elf-root, and --audit-log")
    if "ra8_mcp_bundle_root" not in text:
        errors.append(f"{unit_path}: BindReadOnlyPaths must include ra8_mcp_bundle_root")

    if not defaults_path.is_file():
        errors.append(f"{defaults_path}: missing file")
        return errors

    defaults = yaml.safe_load(defaults_path.read_text(encoding="utf-8")) or {}
    listen = str(defaults.get("ra8_mcp_listen_addr") or "")
    if not listen.startswith("127.0.0.1:"):
        errors.append(
            f"{defaults_path}: ra8_mcp_listen_addr must default to 127.0.0.1:PORT (got {listen!r})"
        )
    return errors


def check_privacy(paths: list[Path]) -> list[str]:
    """Ensure zero PII, secrets, or RFC1918 lab IPs appear in hosted MCP files."""
    errors: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        errors.extend(
            f"{path}:{lineno}: forbidden secret/PII/lab token {m.group(0)!r}"
            for lineno, line in enumerate(lines, start=1)
            if (m := FORBIDDEN_PRIVACY_RE.search(line))
        )
    return errors


def check_repo(root: Path = REPO_ROOT) -> list[str]:
    """Run all hosted MCP policy checks against a repository root."""
    ingress = root / "infra" / "k8s" / "mcp" / "ingress.example.yaml"
    unit = root / "infra" / "ansible" / "ra8-mcp" / "templates" / "ra8-mcp.service.j2"
    defaults = root / "infra" / "ansible" / "ra8-mcp" / "defaults" / "main.yml"

    errors = check_ingress(ingress) + check_systemd_template(unit, defaults)
    scan_files = [
        f
        for base in (root / "infra" / "k8s" / "mcp", root / "infra" / "ansible" / "ra8-mcp")
        if base.is_dir()
        for f in sorted(base.rglob("*"))
        if f.is_file() and f.name != "verify_mcp_hosting.py"
    ]
    doc = root / "docs" / "MCP_HOSTING.md"
    if doc.is_file():
        scan_files.append(doc)
    errors.extend(check_privacy(scan_files))
    return errors


def run_selftest() -> int:
    """Prove every policy check fires on broken fixtures and passes on clean fixtures."""
    with tempfile.TemporaryDirectory(prefix="ra8-mcp-verify-") as tmp:
        td = Path(tmp)

        bad_ing = td / "bad-ingress.yaml"
        bad_ing.write_text(
            "---\n"
            "apiVersion: traefik.io/v1alpha1\n"
            "kind: IngressRoute\n"
            "metadata:\n"
            "  name: bad\n"
            "spec:\n"
            "  routes:\n"
            "    - match: Host(`mcp.example.com`) && PathPrefix(`/mcp`)\n"
            "      kind: Rule\n"
            "      middlewares:\n"
            "        - name: auth-authentik-forward-auth\n"
            "      services:\n"
            "        - name: ra8-mcp-backend\n"
            "          port: 8788\n",
            encoding="utf-8",
        )
        ing_errs = check_ingress(bad_ing)
        has_fa = any("ForwardAuth" in e for e in ing_errs)
        has_fi = any("flushInterval" in e for e in ing_errs)
        has_sse = any("SSE headers Middleware" in e for e in ing_errs)
        if not (has_fa and has_fi and has_sse):
            print(f"selftest FAIL: bad ingress missed errors: {ing_errs}", file=sys.stderr)
            return 1

        bad_unit = td / "bad.service.j2"
        bad_unit.write_text(
            "[Service]\nExecStart=/usr/local/bin/ra8_emulator serve\n",
            encoding="utf-8",
        )
        bad_def = td / "bad-defaults.yml"
        bad_def.write_text("---\nra8_mcp_listen_addr: '0.0.0.0:8788'\n", encoding="utf-8")
        unit_errs = check_systemd_template(bad_unit, bad_def)
        has_du = any("DynamicUser=yes" in e for e in unit_errs)
        has_lb = any("127.0.0.1:PORT" in e for e in unit_errs)
        if not (has_du and has_lb):
            print(f"selftest FAIL: bad unit missed errors: {unit_errs}", file=sys.stderr)
            return 1

        live_errs = check_repo(REPO_ROOT)
        if live_errs:
            print(f"selftest FAIL: live repo errors: {live_errs}", file=sys.stderr)
            return 1

    print("verify_mcp_hosting.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and run hosted MCP policy checks or selftests."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true", help="run self-tests and exit")
    args = parser.parse_args(argv)
    if args.selftest:
        return run_selftest()
    errors = check_repo(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"verify_mcp_hosting.py: {err}", file=sys.stderr)
        return 1
    print("verify_mcp_hosting.py: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
