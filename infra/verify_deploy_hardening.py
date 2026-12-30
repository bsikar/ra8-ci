#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Verify systemd sandboxing, YAML syntax, Ansible secret hygiene, and templates."""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
INFRA_DIR = REPO_ROOT / "infra"

REQUIRED_SYSTEMD_DIRECTIVES = (
    "NoNewPrivileges",
    "ProtectSystem",
    "PrivateTmp",
    "RestrictSUIDSGID",
    "LockPersonality",
)

PERSONAL_HOME_RE = re.compile(r"/home/[A-Za-z0-9_.-]+/\.config/")
PREDICTABLE_TMP_DEST_RE = re.compile(
    r"^\s*(?:dest|src):\s*['\"]?/(?:var/)?t" + r"mp/", re.MULTILINE
)
DISABLED_DIRECTIVE_VALUES = frozenset({"", "no", "false", "off", "0"})


class DeployAuditError(RuntimeError):
    """Raised when a deployment hardening invariant is violated."""


def _expect(*, cond: bool, msg: str) -> None:
    if not cond:
        raise DeployAuditError(msg)


def _active_systemd_directives(text: str) -> dict[str, str]:
    """Parse active non-comment Key=Value lines from a systemd unit file."""
    active: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        key, _, val = line.partition("=")
        active[key.strip()] = val.strip()
    return active


def _display_path(path: Path) -> Path:
    """Return repo-relative path when inside REPO_ROOT, else basename."""
    return path.relative_to(REPO_ROOT) if path.is_relative_to(REPO_ROOT) else Path(path.name)


def check_systemd_units(root: Path = INFRA_DIR) -> int:
    """Verify every .service and .service.j2 file under root enforces core sandboxing."""
    units = sorted(p for p in root.rglob("*.service*") if p.is_file())
    _expect(cond=len(units) > 0, msg="no systemd service units found")
    for unit in units:
        text = unit.read_text(encoding="utf-8")
        rel = _display_path(unit)
        directives = _active_systemd_directives(text)
        for directive in REQUIRED_SYSTEMD_DIRECTIVES:
            val = directives.get(directive, "").lower()
            _expect(
                cond=val not in DISABLED_DIRECTIVE_VALUES,
                msg=f"{rel}: missing or disabled systemd hardening directive {directive}=",
            )
        _expect(
            cond=PERSONAL_HOME_RE.search(text) is None,
            msg=f"{rel}: contains hardcoded personal home config path",
        )
    return len(units)


def check_yaml_files(root: Path = INFRA_DIR) -> int:
    """Parse every YAML file under infra/ with yaml.safe_load_all."""
    files = sorted(list(root.rglob("*.yml")) + list(root.rglob("*.yaml")))
    _expect(cond=len(files) > 0, msg="no YAML files found under infra/")
    for path in files:
        try:
            list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except yaml.YAMLError as exc:
            msg = f"{_display_path(path)}: invalid YAML: {exc}"
            raise DeployAuditError(msg) from exc
    return len(files)


def check_ansible_tmp_paths(root: Path = INFRA_DIR / "ansible") -> int:
    """Reject predictable /tmp or /var/tmp download/extract paths across all Ansible YAML."""
    files = sorted(list(root.rglob("*.yml")) + list(root.rglob("*.yaml")))
    _expect(cond=len(files) > 0, msg="no Ansible YAML files found")
    for path in files:
        text = path.read_text(encoding="utf-8")
        _expect(
            cond=PREDICTABLE_TMP_DEST_RE.search(text) is None,
            msg=(
                f"{_display_path(path)}: uses predictable /tmp or /var/tmp path "
                "instead of ansible.builtin.tempfile"
            ),
        )
    return len(files)


def check_specific_hardening(repo_root: Path = REPO_ROOT) -> None:
    """Verify Traefik timeouts, nginx headers, Ansible no_log/tempfile, and reapers."""
    transport = (repo_root / "infra/k8s/dashboard/serverstransport.yaml").read_text(
        encoding="utf-8"
    )
    _expect(
        cond="forwardingTimeouts:" in transport and "responseHeaderTimeout:" in transport,
        msg="dashboard serverstransport.yaml missing forwardingTimeouts",
    )

    nginx_path = repo_root / "infra/ansible/roles/lab_cache/templates/nginx-lab-cache.conf.j2"
    nginx = nginx_path.read_text(encoding="utf-8")
    _expect(
        cond="server_tokens off;" in nginx,
        msg="nginx-lab-cache.conf.j2 missing server_tokens off",
    )
    _expect(
        cond="X-Content-Type-Options" in nginx,
        msg="nginx-lab-cache.conf.j2 missing X-Content-Type-Options header",
    )
    _expect(
        cond="proxy_connect_timeout" in nginx and "proxy_read_timeout" in nginx,
        msg="nginx-lab-cache.conf.j2 missing proxy timeouts",
    )

    ctrl = (repo_root / "infra/ansible/ra8ci-service/controller-units.yml").read_text(
        encoding="utf-8"
    )
    _expect(
        cond="no_log: true" in ctrl,
        msg="controller-units.yml missing no_log: true on env copy",
    )

    hil_runner = (repo_root / "infra/ansible/roles/hil_bench/tasks/hil_runner.yml").read_text(
        encoding="utf-8"
    )
    _expect(
        cond=(
            "ansible.builtin.tempfile:" in hil_runner
            and PREDICTABLE_TMP_DEST_RE.search(hil_runner) is None
        ),
        msg="hil_runner.yml must use ansible.builtin.tempfile instead of predictable temp dest",
    )
    check_ansible_tmp_paths(repo_root / "infra/ansible")

    for rel in ("infra/azure/bootstrap_regions.sh",):
        body = (repo_root / rel).read_text(encoding="utf-8")
        _expect(
            cond=PERSONAL_HOME_RE.search(body) is None,
            msg=f"{rel}: contains hardcoded personal home config path",
        )

    proxmox_orphans = (repo_root / "scripts/dev/proxmox_lab_orphans.py").read_text(
        encoding="utf-8"
    )
    _expect(
        cond="ConnectTimeout=" in proxmox_orphans and "ServerAliveInterval=" in proxmox_orphans,
        msg="proxmox_lab_orphans.py missing bounded SSH ConnectTimeout/ServerAliveInterval",
    )


def _expect_audit_error(func: object, arg: Path, label: str) -> None:
    """Verify a negative fixture raises DeployAuditError."""
    try:
        func(arg)  # type: ignore[operator]
    except DeployAuditError:
        return
    msg = f"negative fixture was not rejected: {label}"
    raise DeployAuditError(msg)


def _check_negative_fixtures() -> None:
    """Prove systemd/YAML detectors fire on commented, disabled, and malformed fixtures."""
    with tempfile.TemporaryDirectory(prefix="ra8-deploy-hardening-") as tmp:
        root = Path(tmp)
        commented_dir = root / "commented"
        commented_dir.mkdir()
        (commented_dir / "bad.service").write_text(
            "[Service]\n"
            "# NoNewPrivileges=yes\n"
            "ProtectSystem=strict\n"
            "PrivateTmp=yes\n"
            "RestrictSUIDSGID=yes\n"
            "LockPersonality=yes\n",
            encoding="utf-8",
        )
        _expect_audit_error(check_systemd_units, commented_dir, "commented directive")

        disabled_dir = root / "disabled"
        disabled_dir.mkdir()
        (disabled_dir / "bad.service").write_text(
            "[Service]\n"
            "NoNewPrivileges=no\n"
            "ProtectSystem=strict\n"
            "PrivateTmp=yes\n"
            "RestrictSUIDSGID=yes\n"
            "LockPersonality=yes\n",
            encoding="utf-8",
        )
        _expect_audit_error(check_systemd_units, disabled_dir, "disabled directive")

        bad_yaml_dir = root / "badyaml"
        bad_yaml_dir.mkdir()
        (bad_yaml_dir / "broken.yml").write_text("key: [unclosed\n", encoding="utf-8")
        _expect_audit_error(check_yaml_files, bad_yaml_dir, "malformed YAML")

        bad_tmp_dir = root / "badtmp"
        bad_tmp_dir.mkdir()
        (bad_tmp_dir / "tasks.yml").write_text(
            "- name: bad\n  ansible.builtin.get_url:\n    dest: /tmp/predictable.tar.gz\n",
            encoding="utf-8",
        )
        _expect_audit_error(check_ansible_tmp_paths, bad_tmp_dir, "predictable /tmp dest")

        bad_vartmp_dir = root / "badvartmp"
        bad_vartmp_dir.mkdir()
        (bad_vartmp_dir / "tasks.yml").write_text(
            "- name: bad\n  ansible.builtin.unarchive:\n    src: /var/tmp/predictable.tar.gz\n",
            encoding="utf-8",
        )
        _expect_audit_error(check_ansible_tmp_paths, bad_vartmp_dir, "predictable /var/tmp src")


def run_all() -> tuple[int, int]:
    """Run all deployment hardening checks and return (systemd_count, yaml_count)."""
    _check_negative_fixtures()
    unit_count = check_systemd_units()
    yaml_count = check_yaml_files()
    check_specific_hardening()
    return unit_count, yaml_count


def main(argv: list[str] | None = None) -> int:
    """CLI entry point supporting --selftest."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run all deployment hardening assertions and exit non-zero on failure.",
    )
    parser.parse_args(argv)
    try:
        units, yamls = run_all()
    except DeployAuditError as exc:
        sys.stderr.write(f"verify_deploy_hardening: FAIL: {exc}\n")
        return 1
    sys.stdout.write(
        f"verify_deploy_hardening: PASS ({units} systemd units, {yamls} YAML files)\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
