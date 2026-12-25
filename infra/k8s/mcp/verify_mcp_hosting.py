#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Verify hosted MCP (RFC 0001 Mode 3 / RA8EMU-1509) Ansible and K8s invariants.

Checks:
1. Traefik IngressRoute for /mcp and /.well-known/oauth-protected-resource
   NEVER attaches Authentik HTML ForwardAuth middleware, disables SSE buffering
   (flushInterval: "-1"), sets Cache-Control/X-Accel-Buffering headers, and
   matches the Ansible backend port.
2. Systemd unit template enforces DynamicUser=yes, ProtectSystem=strict,
   NoNewPrivileges=yes, loopback --bind 127.0.0.1, Cloudflare-safe
   --sse-keepalive-ms <= 30000, valid RA8EMU-1509 CLI flags, and rejects stale
   unsupported flags (--listen, --elf-root, --auth-key-file, --audit-log).
3. auth-policy.json.j2 and defaults/main.yml match PR #2358 http_auth.zig
   schema (tokens[{principal, sha256, role}]) and OAuth 2.1 scopes.
4. Zero secrets, PII, or RFC1918/CGNAT lab IPs appear in tracked MCP files.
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

MIN_SSE_KEEPALIVE_MS = 1000
MAX_SSE_KEEPALIVE_MS = 30000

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
    "UMask=0027",
)

REQUIRED_EXEC_FLAGS = (
    "--mcp-http",
    "--bind",
    "--port",
    "--public-url",
    "--allow-host",
    "--jwks-url",
    "--issuer",
    "--audience",
    "--auth-policy",
    "--sse-keepalive-ms",
    "--max-sessions",
    "--session-ttl-ms",
    "--rate-limit-per-min",
    "--ram-budget",
)

FORBIDDEN_EXEC_FLAGS = (
    "--listen",
    "--elf-root",
    "--auth-key-file",
    "--audit-log",
)

VALID_OAUTH_SCOPES = frozenset({
    "ra8:mcp:read",
    "ra8:mcp:analyst",
    "ra8:mcp:debug",
    "ra8:mcp:sandbox",
})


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


def _check_route(
    ingress_path: Path,
    route: dict[str, Any],
    expected_port: int | None = None,
) -> tuple[list[str], bool, bool]:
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
    if expected_port is not None:
        errors.extend(
            f"{ingress_path}: route {match_expr!r} port "
            f"{(svc or {}).get('port')!r} != {expected_port}"
            for svc in services
            if int((svc or {}).get("port") or 0) != expected_port
        )
    return errors, is_mcp, is_well_known


def check_ingress(ingress_path: Path, expected_port: int | None = None) -> list[str]:
    """Validate Traefik IngressRoute manifests for MCP Streamable HTTP safety."""
    if not ingress_path.is_file():
        return [f"{ingress_path}: missing file"]
    raw = ingress_path.read_text(encoding="utf-8")
    docs = [d for d in yaml.safe_load_all(raw) if isinstance(d, dict)]

    errors: list[str] = []
    saw_mcp = False
    saw_well_known = False
    saw_sse_headers = False

    for doc in docs:
        errors.extend(_check_doc_annotations(ingress_path, doc))
        kind = doc.get("kind")
        if kind == "Middleware":
            hdrs = ((doc.get("spec") or {}).get("headers") or {}).get("customResponseHeaders") or {}
            cc_ok = hdrs.get("Cache-Control") == "no-cache"
            buf_ok = str(hdrs.get("X-Accel-Buffering")) == "no"
            if cc_ok and buf_ok:
                saw_sse_headers = True
            continue
        if kind != "IngressRoute":
            continue
        for route in (doc.get("spec") or {}).get("routes") or []:
            if not isinstance(route, dict):
                continue
            r_errs, is_mcp, is_wk = _check_route(ingress_path, route, expected_port)
            errors.extend(r_errs)
            saw_mcp = saw_mcp or is_mcp
            saw_well_known = saw_well_known or is_wk

    if not saw_mcp:
        errors.append(f"{ingress_path}: missing IngressRoute rule for /mcp")
    if not saw_well_known:
        errors.append(
            f"{ingress_path}: missing IngressRoute rule for /.well-known/oauth-protected-resource"
        )
    if not saw_sse_headers:
        errors.append(
            f"{ingress_path}: missing SSE headers Middleware "
            "(Cache-Control: no-cache, X-Accel-Buffering: no)"
        )
    return errors


def _extract_exec_start(unit_text: str) -> str:
    """Return the ExecStart= line from a systemd unit template, or empty string."""
    for line in unit_text.splitlines():
        if line.startswith("ExecStart="):
            return line
    return ""


def _load_yaml_mapping(path: Path) -> tuple[dict[str, Any], str | None]:
    """Load a YAML mapping file safely, returning an error string on parse/type failure."""
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return {}, f"{path}: invalid YAML: {exc}"
    if loaded is None:
        return {}, None
    if not isinstance(loaded, dict):
        return {}, f"{path}: expected YAML mapping"
    return loaded, None


def check_systemd_template(unit_path: Path, defaults_path: Path) -> list[str]:
    """Validate systemd unit hardening and RA8EMU-1509 CLI contract."""
    if not unit_path.is_file():
        return [f"{unit_path}: missing file"]
    text = unit_path.read_text(encoding="utf-8")
    errors = [
        f"{unit_path}: missing hardening directive {req!r}"
        for req in REQUIRED_SYSTEMD_LINES
        if req not in text
    ]

    exec_line = _extract_exec_start(text)
    if not exec_line:
        errors.append(f"{unit_path}: missing ExecStart= line")
    else:
        errors.extend(
            f"{unit_path}: ExecStart missing required RA8EMU-1509 flag {flag!r}"
            for flag in REQUIRED_EXEC_FLAGS
            if flag not in exec_line
        )
        errors.extend(
            f"{unit_path}: ExecStart must not pass unsupported flag {flag!r}"
            for flag in FORBIDDEN_EXEC_FLAGS
            if flag in exec_line
        )
        if re.search(r"--mcp-http\s+(?!-)", exec_line):
            errors.append(f"{unit_path}: --mcp-http is a boolean flag; use --bind and --port")

    if not defaults_path.is_file():
        errors.append(f"{defaults_path}: missing file")
        return errors

    defaults, load_err = _load_yaml_mapping(defaults_path)
    if load_err is not None:
        errors.append(load_err)
        return errors
    bind_host = str(defaults.get("ra8_mcp_bind_host") or "")
    if bind_host != "127.0.0.1":
        errors.append(
            f"{defaults_path}: ra8_mcp_bind_host must default to '127.0.0.1' (got {bind_host!r})"
        )
    raw_keepalive = defaults.get("ra8_mcp_sse_keepalive_ms")
    if isinstance(raw_keepalive, bool) or not isinstance(raw_keepalive, int):
        errors.append(
            f"{defaults_path}: ra8_mcp_sse_keepalive_ms must be an integer (got {raw_keepalive!r})"
        )
    elif not (MIN_SSE_KEEPALIVE_MS <= raw_keepalive <= MAX_SSE_KEEPALIVE_MS):
        errors.append(
            f"{defaults_path}: ra8_mcp_sse_keepalive_ms must be "
            f"{MIN_SSE_KEEPALIVE_MS}..{MAX_SSE_KEEPALIVE_MS} (got {raw_keepalive})"
        )
    scopes = defaults.get("ra8_mcp_oauth_scopes")
    if not isinstance(scopes, list) or not scopes:
        errors.append(f"{defaults_path}: ra8_mcp_oauth_scopes must be a non-empty list")
    else:
        errors.extend(
            f"{defaults_path}: unknown OAuth scope {scope!r} (expected PR #2358 scopes)"
            for scope in scopes
            if str(scope) not in VALID_OAUTH_SCOPES
        )
    return errors


def check_auth_policy_template(policy_path: Path) -> list[str]:
    """Ensure auth-policy.json.j2 matches RA8EMU-1509 http_auth.zig schema."""
    if not policy_path.is_file():
        return [f"{policy_path}: missing file"]
    text = policy_path.read_text(encoding="utf-8")
    errors = [
        f"{policy_path}: missing required RA8EMU-1509 schema key {key}"
        for key in ('"tokens"', '"principal"', '"sha256"', '"role"')
        if key not in text
    ]
    errors.extend(
        f"{policy_path}: contains unsupported legacy key {legacy}"
        for legacy in ('"oidc_jwks"', '"token_sha256"', '"schema_version"')
        if legacy in text
    )
    return errors


def check_privacy(paths: list[Path]) -> list[str]:
    """Ensure zero PII, secrets, or RFC1918/CGNAT lab IPs appear in hosted MCP files."""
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
    """Run all hosted MCP contract and security checks against a repository root."""
    ingress = root / "infra" / "k8s" / "mcp" / "ingress.example.yaml"
    unit = root / "infra" / "ansible" / "ra8-mcp" / "templates" / "ra8-mcp.service.j2"
    policy = root / "infra" / "ansible" / "ra8-mcp" / "templates" / "auth-policy.json.j2"
    defaults = root / "infra" / "ansible" / "ra8-mcp" / "defaults" / "main.yml"

    expected_port: int | None = None
    if defaults.is_file():
        loaded, load_err = _load_yaml_mapping(defaults)
        if load_err is None:
            raw_port = loaded.get("ra8_mcp_port")
            if isinstance(raw_port, int) and not isinstance(raw_port, bool):
                expected_port = raw_port

    errors = (
        check_ingress(ingress, expected_port=expected_port)
        + check_systemd_template(unit, defaults)
        + check_auth_policy_template(policy)
    )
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


def _selftest_malformed_defaults(td: Path, bad_unit: Path) -> list[str]:
    """Verify malformed YAML, boolean keepalive, and empty scopes report errors cleanly."""
    failures: list[str] = []
    malformed_def = td / "malformed-defaults.yml"
    malformed_def.write_text("ra8_mcp_sse_keepalive_ms: [unclosed\n", encoding="utf-8")
    mal_errs = check_systemd_template(bad_unit, malformed_def)
    if not any("invalid YAML" in e for e in mal_errs):
        failures.append(f"malformed YAML not reported: {mal_errs}")

    empty_scopes_def = td / "empty-scopes.yml"
    empty_scopes_def.write_text(
        "ra8_mcp_bind_host: '127.0.0.1'\n"
        "ra8_mcp_sse_keepalive_ms: true\n"
        "ra8_mcp_oauth_scopes: []\n",
        encoding="utf-8",
    )
    type_errs = check_systemd_template(bad_unit, empty_scopes_def)
    if not (
        any("must be an integer" in e for e in type_errs)
        and any("non-empty list" in e for e in type_errs)
    ):
        failures.append(f"bool keepalive/empty scopes missed: {type_errs}")
    return failures


def run_selftest() -> int:
    """Prove every policy and contract check fires on broken fixtures and passes live."""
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
        ing_errs = check_ingress(bad_ing, expected_port=8788)
        has_fa = any("ForwardAuth" in e for e in ing_errs)
        has_fi = any("flushInterval" in e for e in ing_errs)
        has_sse = any("SSE headers Middleware" in e for e in ing_errs)
        if not (has_fa and has_fi and has_sse):
            print(f"selftest FAIL: bad ingress missed errors: {ing_errs}", file=sys.stderr)
            return 1

        bad_unit = td / "bad.service.j2"
        bad_unit.write_text(
            "[Service]\n"
            "ExecStart=/usr/local/bin/ra8_emulator serve --listen 127.0.0.1:8787 "
            "--mcp-http 127.0.0.1:8788 --elf-root /var/lib/ra8-mcp/elfs "
            "--audit-log /tmp/a.jsonl\n",
            encoding="utf-8",
        )
        bad_def = td / "bad-defaults.yml"
        bad_def.write_text(
            "---\n"
            "ra8_mcp_bind_host: '0.0.0.0'\n"
            "ra8_mcp_sse_keepalive_ms: 95000\n"
            "ra8_mcp_oauth_scopes: ['ra8:emu.read']\n",
            encoding="utf-8",
        )
        unit_errs = check_systemd_template(bad_unit, bad_def)
        checks = (
            any("DynamicUser=yes" in e for e in unit_errs),
            any("--listen" in e for e in unit_errs),
            any("--elf-root" in e for e in unit_errs),
            any("boolean flag" in e for e in unit_errs),
            any("127.0.0.1" in e for e in unit_errs),
            any("ra8_mcp_sse_keepalive_ms" in e for e in unit_errs),
            any("unknown OAuth scope" in e for e in unit_errs),
        )
        if not all(checks):
            print(f"selftest FAIL: bad unit missed errors: {unit_errs}", file=sys.stderr)
            return 1

        bad_pol = td / "bad-policy.json.j2"
        bad_pol.write_text('{"schema_version": 1, "oidc_jwks": {}}\n', encoding="utf-8")
        pol_errs = check_auth_policy_template(bad_pol)
        has_tok = any('"tokens"' in e for e in pol_errs)
        has_leg = any('"oidc_jwks"' in e for e in pol_errs)
        if not (has_tok and has_leg):
            print(f"selftest FAIL: bad policy missed errors: {pol_errs}", file=sys.stderr)
            return 1

        live_errs = _selftest_malformed_defaults(td, bad_unit) + check_repo(REPO_ROOT)
        if live_errs:
            print(f"selftest FAIL: errors: {live_errs}", file=sys.stderr)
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
