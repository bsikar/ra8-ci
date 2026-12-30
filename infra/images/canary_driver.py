# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Provider drivers and data models for the RA8 golden-image canary gate."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

REPO_ROOT = Path(__file__).resolve().parents[2]
CANARY_MANAGED_BY = "ra8-ci"
DEFAULT_PROXMOX_CANARY_LINUX_VMID = 9991
DEFAULT_PROXMOX_CANARY_WINDOWS_VMID = 9992
DEFAULT_HYPERV_VSWITCH = "Default Switch"
DEFAULT_GUEST_USER_LINUX = "ra8ci"
DEFAULT_GUEST_USER_PROXMOX_LINUX = "terraform-lab"
DEFAULT_GUEST_USER_WINDOWS = "Administrator"
AZURE_WINDOWS_COMPUTER_NAME_MAX = 15
CANARY_CMD_TIMEOUT_SECONDS = 600
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127
UNSAFE_CANARY_CHARS = frozenset("'\"`$;|&<>")
DEFAULT_AZURE_RG = "rg-ra8ci-images"
DEFAULT_AZURE_GALLERY = "ra8ci_gallery"
DEFAULT_AZURE_LOCATION = "eastus2"
DEFAULT_GCP_ZONE = "us-central1-a"
DEFAULT_PROXMOX_SSH_HOST = "pve"
DEFAULT_HYPERV_VHD_DIR = r"D:\Hyper-V\Virtual Hard Disks"
DEFAULT_HIL_UPLOAD_HOST = ""
DEFAULT_HIL_UPLOAD_PORT = 443
AZURE_WIN_COMPUTER_NAME_MAX = 15
CLI_TIMEOUT_SECONDS = 300
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:@/\\-]+$")

class CanaryError(ValueError):
    """Raised when canary configuration or tier dispatch is invalid."""


@dataclass(frozen=True)
class CanaryTarget:
    """Candidate image target to canary-boot and optionally promote."""

    target: str
    tier: str
    os_name: str
    candidate_ref: str
    promoted_ref: str
    manifest_digest: str


@dataclass(frozen=True)
class CanaryResult:
    """Outcome of booting, smoke-checking, and cleaning up one tier canary VM."""

    target: str
    tier: str
    os_name: str
    candidate_ref: str
    vm_name: str
    passed: bool
    cleaned_up: bool
    smoke_output: str
    error: str = ""


@dataclass(frozen=True)
class DriverConfig:
    """Cloud and lab endpoint settings for ``SubprocessCanaryDriver``."""

    apply: bool = False
    azure_rg: str = DEFAULT_AZURE_RG
    gcp_project: str = ""
    gcp_zone: str = DEFAULT_GCP_ZONE
    proxmox_ssh_host: str = DEFAULT_PROXMOX_SSH_HOST
    proxmox_canary_vmid_linux: int = DEFAULT_PROXMOX_CANARY_LINUX_VMID
    proxmox_canary_vmid_windows: int = DEFAULT_PROXMOX_CANARY_WINDOWS_VMID
    proxmox_canary_ip: str = ""
    hyperv_ssh_host: str = ""
    hyperv_vswitch: str = DEFAULT_HYPERV_VSWITCH
    hyperv_vhd_dir: str = DEFAULT_HYPERV_VHD_DIR
    host_platform: str = ""


@dataclass(frozen=True)
class GateOptions:
    """Options controlling canary execution, smoke scope, and promotion."""

    promote: bool = True
    stamp: str | None = None
    hil_host: str = DEFAULT_HIL_UPLOAD_HOST
    hil_port: int = DEFAULT_HIL_UPLOAD_PORT
    include_repo_smoke: bool = False


class CanaryDriver(Protocol):
    """Tier-specific canary lifecycle operations."""

    def boot_canary(self, target: CanaryTarget, vm_name: str) -> str:
        """Create one disposable candidate VM and return its endpoint identifier."""

    def run_smoke(self, target: CanaryTarget, vm_name: str, endpoint: str, command: str) -> str:
        """Execute toolchain and firmware/emulator smoke verification inside ``vm_name``."""

    def destroy_canary(self, target: CanaryTarget, vm_name: str) -> bool:
        """Delete the disposable canary VM and return whether cleanup succeeded."""

    def promote_candidate(self, target: CanaryTarget) -> bool:
        """Promote the verified candidate artifact and return whether promotion ran."""


def azure_windows_computer_name(vm_name: str) -> str:
    """Derive a valid <=15-char NetBIOS computer name for Azure Windows VMs."""
    digits = "".join(ch for ch in vm_name if ch.isdigit())
    suffix = digits[-8:] if digits else "00000001"
    name = f"ra8win{suffix}"
    return name[:AZURE_WINDOWS_COMPUTER_NAME_MAX]


def _ps_quote(value: str) -> str:
    """Single-quote a literal string for PowerShell."""
    return "'" + value.replace("'", "''") + "'"


class SubprocessCanaryDriver:
    """Real cloud/local CLI driver implementing 1-VM-per-tier canary checks."""

    def __init__(self, *, apply: bool = False, config: DriverConfig | None = None) -> None:
        """Initialize the CLI driver in dry-run (default) or live ``apply`` mode."""
        self.cfg = config if config is not None else DriverConfig(apply=apply)
        self.apply = self.cfg.apply

    @staticmethod
    def _validate_token(value: str, label: str) -> str:
        if (
            not value
            or value.startswith("-")
            or any(
                ch.isspace()
                or ch in UNSAFE_CANARY_CHARS
                or ord(ch) < PRINTABLE_ASCII_MIN
                or ord(ch) == ASCII_DEL
                for ch in value
            )
        ):
            msg = f"unsafe canary {label}: {value!r}"
            raise CanaryError(msg)
        return value

    @staticmethod
    def _validate_ps_value(value: str, label: str) -> str:
        """Validate a Windows path/switch name before single-quoted PowerShell embedding."""
        if (
            not value
            or value.strip() != value
            or any(
                ch in UNSAFE_CANARY_CHARS
                or ord(ch) < PRINTABLE_ASCII_MIN
                or ord(ch) == ASCII_DEL
                for ch in value
            )
        ):
            msg = f"unsafe canary {label}: {value!r}"
            raise CanaryError(msg)
        return value

    def _run(self, cmd: list[str], *, stdin_text: str | None = None) -> str:
        if not self.apply:
            return f"DRY-RUN: {' '.join(cmd)}"
        try:
            proc = subprocess.run(  # noqa: S603 -- validated fixed CLI argv
                cmd,
                cwd=REPO_ROOT,
                input=stdin_text,
                check=True,
                capture_output=True,
                text=True,
                timeout=CANARY_CMD_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            msg = f"canary CLI failed ({cmd[0]}): {exc}"
            raise CanaryError(msg) from exc
        return proc.stdout.strip()

    def _require_gcp_project(self) -> str:
        project = self.cfg.gcp_project.strip()
        if not project:
            if self.apply:
                msg = "gcp tier requires explicit --gcp-project"
                raise CanaryError(msg)
            return "unset-gcp-project"
        return self._validate_token(project, "gcp_project")

    def _hyperv_ssh_cmd(self, ps_command: str) -> list[str]:
        platform_name = self.cfg.host_platform or sys.platform
        if platform_name == "win32":
            return ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_command]
        host = (self.cfg.hyperv_ssh_host or os.environ.get("RA8_HYPERV_SSH_HOST", "")).strip()
        if not host:
            if self.apply:
                msg = "hyperv tier on non-Windows requires --hyperv-ssh-host"
                raise CanaryError(msg)
            host = "unset-hyperv-host"
        else:
            host = self._validate_token(host, "hyperv_ssh_host")
        remote = f"powershell.exe -NoProfile -NonInteractive -Command {shlex.quote(ps_command)}"
        return ["ssh", "-o", "BatchMode=yes", "-o", "RequestTTY=no", host, remote]

    def _proxmox_canary_vmid(self, target: CanaryTarget) -> str:
        vmid = (
            self.cfg.proxmox_canary_vmid_windows
            if target.os_name == "windows"
            else self.cfg.proxmox_canary_vmid_linux
        )
        return str(vmid)

    def _boot_azure(
        self, target: CanaryTarget, vm_name: str, candidate_ref: str, digest: str
    ) -> str:
        rg = self._validate_token(self.cfg.azure_rg, "azure_rg")
        cmd = [
            "az",
            "vm",
            "create",
            "--resource-group",
            rg,
            "--name",
            vm_name,
            "--image",
            candidate_ref,
            "--tags",
            f"managed-by={CANARY_MANAGED_BY}",
            "purpose=image-canary",
            "channel=candidate",
            f"manifest-digest={digest}",
            "--output",
            "json",
        ]
        if target.os_name == "windows":
            cmd.extend(["--computer-name", azure_windows_computer_name(vm_name)])
        return self._run(cmd)

    def _boot_gcp(self, vm_name: str, candidate_ref: str) -> str:
        project = self._require_gcp_project()
        zone = self._validate_token(self.cfg.gcp_zone, "gcp_zone")
        return self._run(
            [
                "gcloud",
                "compute",
                "instances",
                "create",
                vm_name,
                f"--project={project}",
                f"--zone={zone}",
                "--provisioning-model=SPOT",
                "--instance-termination-action=DELETE",
                "--max-run-duration=30m",
                "--boot-disk-auto-delete",
                f"--image={candidate_ref}",
                f"--labels=managed-by={CANARY_MANAGED_BY},purpose=image-canary,channel=candidate",
                "--format=json",
            ]
        )

    def _boot_proxmox(self, target: CanaryTarget, vm_name: str, candidate_ref: str) -> str:
        host = self._validate_token(self.cfg.proxmox_ssh_host, "proxmox_ssh_host")
        cand_vmid = self._validate_token(candidate_ref.split(":", 1)[-1], "candidate_vmid")
        canary_vmid = self._proxmox_canary_vmid(target)
        boot_script = (
            "set -euo pipefail\n"
            'cand="$1"; canary="$2"; name="$3"\n'
            'qm stop "$canary" --skiplock 1 >/dev/null 2>&1 || true\n'
            'qm destroy "$canary" --purge 1 >/dev/null 2>&1 || true\n'
            'qm clone "$cand" "$canary" --name "$name" --full 0 >/dev/null\n'
            'qm start "$canary" >/dev/null\n'
            "for _ in $(seq 1 30); do\n"
            '  ip=$(qm guest cmd "$canary" network-get-interfaces 2>/dev/null '
            "| python3 -c 'import json,sys; "
            "d=json.load(sys.stdin); "
            'ips=[a["ip-address"] for i in d for a in i.get("ip-addresses",[]) '
            'if a.get("ip-address-type")=="ipv4" and not a["ip-address"].startswith("127.")]; '
            "print(ips[0] if ips else \"\")' 2>/dev/null || true)\n"
            '  if [ -n "$ip" ]; then printf "%s\\n" "$ip"; exit 0; fi\n'
            "  sleep 2\n"
            "done\n"
            'echo "error: canary guest IP not reported by guest agent" >&2; exit 1\n'
        )
        out = self._run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "RequestTTY=no",
                host,
                "sudo",
                "-n",
                "/bin/bash",
                "-s",
                "--",
                cand_vmid,
                canary_vmid,
                vm_name,
            ],
            stdin_text=boot_script,
        )
        if self.cfg.proxmox_canary_ip:
            return self._validate_token(self.cfg.proxmox_canary_ip, "proxmox_canary_ip")
        return out

    def _boot_hyperv(self, vm_name: str, candidate_ref: str) -> str:
        vhd_dir = self._validate_ps_value(self.cfg.hyperv_vhd_dir, "hyperv_vhd_dir")
        vhd_base = vhd_dir.rstrip("\\")
        diff_vhd = f"{vhd_base}\\{vm_name}.vhdx"
        ps = (
            "$ErrorActionPreference = 'Stop'; "
            f"New-Item -ItemType Directory -Force -Path {_ps_quote(vhd_dir)} | Out-Null; "
            f"New-VHD -Path {_ps_quote(diff_vhd)} -ParentPath {_ps_quote(candidate_ref)} "
            "-Differencing | Out-Null; "
            f"New-VM -Name {_ps_quote(vm_name)} -Generation 2 -MemoryStartupBytes 2GB "
            f"-VHDPath {_ps_quote(diff_vhd)} -SwitchName {_ps_quote(self.cfg.hyperv_vswitch)} "
            "| Out-Null; "
            f"Start-VM -Name {_ps_quote(vm_name)}; "
            "for ($i = 0; $i -lt 30; $i++) { "
            f"$ip = (Get-VMNetworkAdapter -VMName {_ps_quote(vm_name)}).IPAddresses | "
            "Where-Object { $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+$' } | Select-Object -First 1; "
            "if ($ip) { Write-Output $ip; exit 0 }; Start-Sleep -Seconds 2 }; "
            "throw 'Hyper-V canary guest IP not acquired'"
        )
        return self._run(self._hyperv_ssh_cmd(ps))

    def boot_canary(self, target: CanaryTarget, vm_name: str) -> str:
        """Provision one tagged disposable canary VM via the tier's CLI."""
        vm_name = self._validate_token(vm_name, "vm_name")
        candidate_ref = self._validate_token(target.candidate_ref, "candidate_ref")
        digest = self._validate_token(target.manifest_digest, "manifest_digest")
        if target.tier == "azure":
            return self._boot_azure(target, vm_name, candidate_ref, digest)
        if target.tier == "gcp":
            return self._boot_gcp(vm_name, candidate_ref)
        if target.tier == "proxmox":
            return self._boot_proxmox(target, vm_name, candidate_ref)
        if target.tier == "hyperv":
            return self._boot_hyperv(vm_name, candidate_ref)
        msg = f"unsupported tier: {target.tier}"
        raise CanaryError(msg)

    def _smoke_ssh_guest(
        self,
        *,
        guest_ip: str,
        guest_user: str,
        jump_host: str,
        command: str,
    ) -> str:
        ip = self._validate_token(guest_ip.strip(), "guest_ip")
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
        ]
        if jump_host:
            cmd.extend(["-J", self._validate_token(jump_host, "ssh_jump_host")])
        cmd.extend([f"{guest_user}@{ip}", command])
        return self._run(cmd)

    def run_smoke(self, target: CanaryTarget, vm_name: str, endpoint: str, command: str) -> str:
        """Run toolchain and firmware/emulator smoke checks inside the canary VM."""
        vm_name = self._validate_token(vm_name, "vm_name")
        if not self.apply:
            return f"DRY-RUN smoke on {vm_name} ({target.os_name}): {command[:64]}..."
        if target.tier == "azure":
            rg = self._validate_token(self.cfg.azure_rg, "azure_rg")
            cmd_id = "RunPowerShellScript" if target.os_name == "windows" else "RunShellScript"
            return self._run(
                [
                    "az",
                    "vm",
                    "run-command",
                    "invoke",
                    "--resource-group",
                    rg,
                    "--name",
                    vm_name,
                    "--command-id",
                    cmd_id,
                    "--scripts",
                    command,
                    "--query",
                    "value[].message",
                    "-o",
                    "tsv",
                ]
            )
        if target.tier == "gcp":
            project = self._require_gcp_project()
            zone = self._validate_token(self.cfg.gcp_zone, "gcp_zone")
            return self._run(
                [
                    "gcloud",
                    "compute",
                    "ssh",
                    vm_name,
                    f"--project={project}",
                    f"--zone={zone}",
                    "--command",
                    command,
                ]
            )
        if target.tier == "proxmox":
            user = (
                DEFAULT_GUEST_USER_WINDOWS
                if target.os_name == "windows"
                else DEFAULT_GUEST_USER_PROXMOX_LINUX
            )
            return self._smoke_ssh_guest(
                guest_ip=endpoint,
                guest_user=user,
                jump_host=self.cfg.proxmox_ssh_host,
                command=command,
            )
        if target.tier == "hyperv":
            hv_host = (
                self.cfg.hyperv_ssh_host or os.environ.get("RA8_HYPERV_SSH_HOST", "")
            ).strip()
            return self._smoke_ssh_guest(
                guest_ip=endpoint,
                guest_user=DEFAULT_GUEST_USER_LINUX,
                jump_host=hv_host,
                command=command,
            )
        msg = f"smoke verification not implemented for tier: {target.tier}"
        raise CanaryError(msg)

    def destroy_canary(self, target: CanaryTarget, vm_name: str) -> bool:
        """Delete the disposable canary VM for ``target``."""
        vm_name = self._validate_token(vm_name, "vm_name")
        if target.tier == "azure":
            rg = self._validate_token(self.cfg.azure_rg, "azure_rg")
            self._run(
                [
                    "az",
                    "vm",
                    "delete",
                    "--resource-group",
                    rg,
                    "--name",
                    vm_name,
                    "--yes",
                    "--force-deletion",
                    "yes",
                ]
            )
            return True
        if target.tier == "gcp":
            project = self._require_gcp_project()
            zone = self._validate_token(self.cfg.gcp_zone, "gcp_zone")
            self._run(
                [
                    "gcloud",
                    "compute",
                    "instances",
                    "delete",
                    vm_name,
                    f"--project={project}",
                    f"--zone={zone}",
                    "--quiet",
                ]
            )
            return True
        if target.tier == "proxmox":
            host = self._validate_token(self.cfg.proxmox_ssh_host, "proxmox_ssh_host")
            canary_vmid = self._proxmox_canary_vmid(target)
            script = (
                "set -euo pipefail\n"
                'canary="$1"\n'
                'qm stop "$canary" --skiplock 1 >/dev/null 2>&1 || true\n'
                'qm destroy "$canary" --purge 1 >/dev/null 2>&1 || true\n'
            )
            self._run(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "RequestTTY=no",
                    host,
                    "sudo",
                    "-n",
                    "/bin/bash",
                    "-s",
                    "--",
                    canary_vmid,
                ],
                stdin_text=script,
            )
            return True
        if target.tier == "hyperv":
            vhd_dir = self._validate_ps_value(self.cfg.hyperv_vhd_dir, "hyperv_vhd_dir")
            vhd_base = vhd_dir.rstrip("\\")
            diff_vhd = f"{vhd_base}\\{vm_name}.vhdx"
            ps = (
                "$ErrorActionPreference = 'Stop'; "
                f"$vm = Get-VM -Name {_ps_quote(vm_name)} -ErrorAction SilentlyContinue; "
                f"if ($vm) {{ Stop-VM -Name {_ps_quote(vm_name)} -TurnOff -Force "
                "-ErrorAction SilentlyContinue; "
                f"Remove-VM -Name {_ps_quote(vm_name)} -Force }}; "
                f"if (Test-Path {_ps_quote(diff_vhd)}) "
                f"{{ Remove-Item -Force {_ps_quote(diff_vhd)} }}"
            )
            self._run(self._hyperv_ssh_cmd(ps))
            return True
        msg = f"canary destroy not implemented for tier: {target.tier}"
        raise CanaryError(msg)

    def _promote_proxmox(self, candidate_ref: str, promoted_ref: str, digest: str) -> bool:
        host = self._validate_token(self.cfg.proxmox_ssh_host, "proxmox_ssh_host")
        cand_vmid = self._validate_token(candidate_ref.split(":", 1)[-1], "candidate_vmid")
        prom_vmid = self._validate_token(promoted_ref.split(":", 1)[-1], "promoted_vmid")
        if cand_vmid == prom_vmid:
            return False
        promote_script = (
            "set -euo pipefail\n"
            'cand="$1"; prom="$2"; digest="$3"\n'
            'qm config "$cand" >/dev/null\n'
            'backup="9098"\n'
            'qm set "$backup" --protection 0 >/dev/null 2>&1 || true\n'
            'qm destroy "$backup" --purge 1 >/dev/null 2>&1 || true\n'
            'qm clone "$cand" "$backup" --name "ra8-lab-promote-stage" --full 1\n'
            'qm set "$prom" --protection 0 >/dev/null 2>&1 || true\n'
            'qm destroy "$prom" --purge 1 >/dev/null 2>&1 || true\n'
            'qm clone "$backup" "$prom" --name "ra8-lab-promoted-${prom}" --full 1\n'
            'qm set "$prom" --description "Promoted RA8 CI template; manifest_digest=${digest}"\n'
            'qm template "$prom"\n'
            'qm set "$prom" --protection 1\n'
            'qm destroy "$backup" --purge 1 >/dev/null 2>&1 || true\n'
        )
        self._run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "RequestTTY=no",
                host,
                "sudo",
                "-n",
                "/bin/bash",
                "-s",
                "--",
                cand_vmid,
                prom_vmid,
                digest,
            ],
            stdin_text=promote_script,
        )
        return True

    def promote_candidate(self, target: CanaryTarget) -> bool:
        """Promote the verified candidate artifact and return True only when promotion ran."""
        candidate_ref = self._validate_token(target.candidate_ref, "candidate_ref")
        digest = self._validate_token(target.manifest_digest, "manifest_digest")
        if target.tier == "azure":
            self._run(
                [
                    "az",
                    "sig",
                    "image-version",
                    "update",
                    "--ids",
                    candidate_ref,
                    "--set",
                    "publishingProfile.excludeFromLatest=false",
                    "tags.channel=promoted",
                ]
            )
            return True
        if target.tier == "gcp":
            project = self._require_gcp_project()
            family = self._validate_token(
                target.promoted_ref.removeprefix("family:"), "gcp_family"
            )
            promoted_name = f"{family}-{digest[:8]}"
            self._run(
                [
                    "gcloud",
                    "compute",
                    "images",
                    "create",
                    promoted_name,
                    f"--project={project}",
                    f"--source-image={candidate_ref}",
                    f"--family={family}",
                    f"--labels=managed-by={CANARY_MANAGED_BY},channel=promoted,manifest-digest={digest}",
                ]
            )
            return True
        if target.tier == "proxmox":
            return self._promote_proxmox(candidate_ref, target.promoted_ref, digest)
        if target.tier == "hyperv":
            prom_ref = self._validate_token(target.promoted_ref, "promoted_ref")
            backup_ref = f"{prom_ref}.prev-{digest[:8]}"
            ps = (
                "$ErrorActionPreference = 'Stop'; "
                f"if (-not (Test-Path {_ps_quote(candidate_ref)})) {{ "
                "throw 'missing candidate VHDX' }; "
                f"if (Test-Path {_ps_quote(prom_ref)}) {{ "
                f"Set-ItemProperty -Path {_ps_quote(prom_ref)} -Name IsReadOnly -Value $false; "
                f"Move-Item -Force -Path {_ps_quote(prom_ref)} "
                f"-Destination {_ps_quote(backup_ref)} }}; "
                f"Move-Item -Force -Path {_ps_quote(candidate_ref)} "
                f"-Destination {_ps_quote(prom_ref)}; "
                f"Set-ItemProperty -Path {_ps_quote(prom_ref)} -Name IsReadOnly -Value $true"
            )
            self._run(self._hyperv_ssh_cmd(ps))
            return True
        msg = f"promotion not implemented for tier: {target.tier}"
        raise CanaryError(msg)

