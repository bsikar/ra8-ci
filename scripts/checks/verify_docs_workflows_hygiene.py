#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Verify GitHub workflow least-privilege, script curl timeouts, and docs/SVG hygiene."""

from __future__ import annotations

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)#]+)(?:#[^)]*)?\)")
FORBIDDEN_DOC_RE = re.compile(
    r"/home/[A-Za-z0-9_.-]+/\.config/"
    r"|\b10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.\d+\.\d+"
    r"|\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+"
    r"|gh[ps]_[A-Za-z0-9]{20,}|AK" r"IA[0-9A-Z]{16}|BEGIN " r"PRIVATE KEY"
)

HARDENED_CURL_SCRIPTS = (
    "scripts/dev/prepare_proxmox_lab_linux_template.sh",
    "scripts/dev/prepare_proxmox_lab_windows_template.sh",
    "scripts/dev/setup_lab_cache.sh",
    "scripts/dev/provision_dev_box_toolchain.sh",
    "scripts/dev/bake_proxmox_lab_template.sh",
    "scripts/ci/lib/lang_toolchains.sh",
)


class HygieneError(RuntimeError):
    """Raised when a workflow, script, or documentation hygiene check fails."""


def _expect(*, cond: bool, msg: str) -> None:
    if not cond:
        raise HygieneError(msg)


def check_workflows(repo_root: Path = REPO_ROOT) -> int:
    """Verify GitHub workflows set job timeouts, step-scoped secrets, and curl bounds."""
    wf_dir = repo_root / ".github" / "workflows"
    files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
    _expect(cond=len(files) > 0, msg="no workflow YAML files found")
    for wf in files:
        data = yaml.safe_load(wf.read_text(encoding="utf-8"))
        _expect(cond=isinstance(data, dict), msg=f"{wf.name}: invalid YAML mapping")
        jobs = data.get("jobs", {})
        _expect(cond=isinstance(jobs, dict) and len(jobs) > 0, msg=f"{wf.name}: missing jobs")
        for job_name, job in jobs.items():
            _expect(
                cond=isinstance(job.get("timeout-minutes"), int) and job["timeout-minutes"] > 0,
                msg=f"{wf.name}:{job_name}: missing positive timeout-minutes",
            )
            job_env = job.get("env") or {}
            _expect(
                cond="RA8_PIN_BOT_PRIVATE_KEY" not in job_env,
                msg=f"{wf.name}:{job_name}: private key secret must be step-scoped, not job env",
            )
            for step in job.get("steps", []):
                run_cmd = step.get("run")
                if isinstance(run_cmd, str):
                    _expect(
                        cond="set -euo pipefail" in run_cmd,
                        msg=f"{wf.name}:{job_name}:{step.get('name')}: missing set -euo pipefail",
                    )
                    if "curl " in run_cmd:
                        _expect(
                            cond="--connect-timeout" in run_cmd and "--max-time" in run_cmd,
                            msg=f"{wf.name}:{job_name}:{step.get('name')}: curl missing timeouts",
                        )
    return len(files)


def check_hardened_scripts(repo_root: Path = REPO_ROOT) -> int:
    """Verify hardened download scripts bound curl timeouts and format_code sets pipefail."""
    for rel in HARDENED_CURL_SCRIPTS:
        text = (repo_root / rel).read_text(encoding="utf-8")
        _expect(
            cond="--connect-timeout" in text and "--max-time" in text,
            msg=f"{rel}: missing --connect-timeout / --max-time on curl invocations",
        )
    fmt_code = (repo_root / "scripts/checks/format_code.sh").read_text(encoding="utf-8")
    _expect(
        cond="pipefail" in fmt_code,
        msg="scripts/checks/format_code.sh: missing pipefail option",
    )
    return len(HARDENED_CURL_SCRIPTS) + 1


def check_docs_and_svgs(repo_root: Path = REPO_ROOT) -> tuple[int, int]:
    """Verify relative links, README docs index completeness, SVG XML, and zero PII."""
    docs_dir = repo_root / "docs"
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    doc_files = sorted(docs_dir.glob("*.md"))
    for doc in doc_files:
        _expect(
            cond=f"docs/{doc.name}" in readme,
            msg=f"README.md does not index docs/{doc.name}",
        )

    md_files = [repo_root / "README.md", *sorted(docs_dir.rglob("*.md"))]
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        rel = md.relative_to(repo_root)
        _expect(
            cond=FORBIDDEN_DOC_RE.search(text) is None,
            msg=f"{rel}: matched forbidden PII/RFC1918/secret pattern",
        )
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in LINK_RE.finditer(line):
                target = match.group(1).strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "file://")):
                    continue
                resolved = (md.parent / target).resolve()
                _expect(
                    cond=resolved.exists(),
                    msg=f"{rel}:{lineno}: broken relative link target {target!r}",
                )

    svgs = sorted((docs_dir / "diagrams").glob("*.svg"))
    for svg in svgs:
        raw = svg.read_text(encoding="utf-8")
        rel = svg.relative_to(repo_root)
        try:
            ET.fromstring(raw)  # noqa: S314 -- trusted first-party repo SVG diagrams
        except ET.ParseError as exc:
            msg = f"{rel}: invalid XML: {exc}"
            raise HygieneError(msg) from exc
        _expect(
            cond=FORBIDDEN_DOC_RE.search(raw) is None,
            msg=f"{rel}: matched forbidden PII/RFC1918/secret pattern",
        )
    return len(md_files), len(svgs)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point supporting --selftest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run workflow, script, and documentation hygiene checks.",
    )
    parser.parse_args(argv)
    try:
        wf_count = check_workflows()
        script_count = check_hardened_scripts()
        md_count, svg_count = check_docs_and_svgs()
    except HygieneError as exc:
        sys.stderr.write(f"verify_docs_workflows_hygiene: FAIL: {exc}\n")
        return 1
    sys.stdout.write(
        "verify_docs_workflows_hygiene: PASS "
        f"({wf_count} workflows, {script_count} scripts, {md_count} docs, {svg_count} SVGs)\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
