#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Manage, run, stream logs, and connect to disposable Proxmox lab VMs.

Supports running detached server-side CI, live log streaming (with non-terminating
Ctrl+C detachment), multi-machine observation, interactive/direct SSH selection,
and comprehensive teardown.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import proxmox_lab_orphans

SSH_ALIAS = "pve"

# The Windows lab credential lives in a root-owned file on the Proxmox host and
# is read at the point of use by the runner. This controller never reads it,
# never forwards it, and reports presence as a boolean and nothing else.
WINDOWS_CREDENTIAL_FILE = "/etc/ra8-lab/windows-password"
WINDOWS_CREDENTIAL_ENV = "RA8_LAB_WINDOWS_PASSWORD"
DEFAULT_USER = "terraform-lab"
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent

LAB_VM_ID_MIN = 9000
LAB_VM_ID_MAX = 9099
LAB_VM_ID_UPPER_BOUND = 9100
QM_LIST_MIN_FIELDS = 3
SSH_TARGET_ARG_INDEX = 2
SSH_COMMAND_ARG_INDEX = 3

LAB_CI_BRIDGE = "vmbr19"
LAB_CI_SUBNET = os.environ.get("RA8_LAB_CI_SUBNET", "198.51.100.0/24")
LAB_CI_GATEWAY = os.environ.get("RA8_LAB_CI_GATEWAY", "198.51.100.1")
LAB_CI_ADDRESS_PREFIX = os.environ.get("RA8_LAB_CI_ADDRESS_PREFIX", "198.51.100.")
LAB_DEFAULT_LINUX_VM_ID = 9002
DEV_VM_ID = 9000
WINDOWS_VM_ID = 9010
WINDOWS_GUEST_IP = os.environ.get("RA8_LAB_WIN_GUEST_IP", "192.0.2.20")
PROTECTED_TEMPLATE_IDS = {9001, 9011, 9012}
LINUX_RESERVED_IDS = {DEV_VM_ID, 9001, 9011, 9012, WINDOWS_VM_ID}


def _ssh_bash_script(script: str) -> int:
    """Execute one bash script over SSH on Proxmox and return its exit code."""
    proc = subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
        ["ssh", "-o", "BatchMode=yes", "-o", "RequestTTY=no", SSH_ALIAS, "sudo -n /bin/bash -s"],  # noqa: S607 -- ssh from PATH
        input=script,
        text=True,
        check=False,
    )
    return proc.returncode


def _require(cond: bool, message: str) -> None:
    """Raise AssertionError with message when cond is false."""
    if not cond:
        raise AssertionError(message)


def linux_vm_identity(value: str | int) -> tuple[int, str]:
    """Validate a disposable Linux VMID and return its VMID/address pair."""
    raw = str(value)
    if not re.fullmatch(r"90[0-9]{2}", raw):
        msg = "Linux VMID must be a decimal ID from 9000 through 9099"
        raise ValueError(msg)
    vmid = int(raw)
    if vmid in LINUX_RESERVED_IDS:
        msg = f"VMID {vmid} is reserved for a template or Windows guest"
        raise ValueError(msg)
    return vmid, f"{LAB_CI_ADDRESS_PREFIX}{vmid - 9000 + 10}"


def run_paths(profile: str, run_id: str, vmid: int) -> dict[str, str]:
    """Build validated per-run controller paths and a per-VM ownership lock."""
    if profile not in {"linux", "windows"} or not re.fullmatch(r"[0-9a-f]{16}", run_id):
        msg = "invalid lab profile or run ID"
        raise ValueError(msg)
    if not LAB_VM_ID_MIN <= vmid <= LAB_VM_ID_MAX:
        msg = "VMID is outside the reserved lab range"
        raise ValueError(msg)
    run_dir = f"/var/lib/ra8-lab/{profile}/{run_id}"
    log_dir = f"/var/log/ra8-lab/{profile}"
    return {
        "run_dir": run_dir,
        "archive": f"{run_dir}/source.tar",
        "runner": f"{run_dir}/runner.sh",
        "log": f"{log_dir}/{run_id}.log",
        "status": f"{log_dir}/{run_id}.status",
        "pid": f"{log_dir}/{run_id}.pid",
        "lock": f"/var/lock/ra8-lab-{profile}-{vmid}.lock",
    }


def vm_ip(vmid: int) -> str:
    """Resolve an approved lab VMID to its guest address."""
    in_range = LAB_VM_ID_MIN <= vmid <= LAB_VM_ID_MAX
    if in_range and vmid not in PROTECTED_TEMPLATE_IDS and vmid != DEV_VM_ID:
        if vmid == WINDOWS_VM_ID:
            return WINDOWS_GUEST_IP
        offset = vmid - 9000 + 10
        return f"{LAB_CI_ADDRESS_PREFIX}{offset}"
    msg = f"VMID {vmid} is outside the guest address allowlist"
    raise ValueError(msg)


def linux_network_cleanup_action(other_run_tables: bool, bridge_ports: bool) -> str:
    """Choose whether a destroyed Linux run may remove the shared bridge."""
    return "preserve" if other_run_tables or bridge_ports else "remove"


def get_active_vms(*, strict: bool = False) -> list[dict[str, Any]]:
    """Query Proxmox for all lab VMs in the 9000-9099 range."""
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "RequestTTY=no", SSH_ALIAS, "sudo -n qm list"]
    try:
        proc = subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as err:
        sys.stderr.write(f"error: failed to query Proxmox VMs: {err.stderr}\n")
        if strict:
            raise
        return []

    vms: list[dict[str, Any]] = []
    lines = proc.stdout.strip().splitlines()
    if not lines:
        return []

    for line in lines[1:]:
        parts = line.split()
        if len(parts) < QM_LIST_MIN_FIELDS:
            continue
        try:
            vmid = int(parts[0])
        except ValueError:
            continue

        if LAB_VM_ID_MIN <= vmid < LAB_VM_ID_UPPER_BOUND and vmid != DEV_VM_ID:
            name = parts[1]
            status = parts[2]
            run_match = re.search(r"-([0-9a-f]{16})$", name)
            run_id = run_match.group(1) if run_match else ""
            if "template" in name or vmid in PROTECTED_TEMPLATE_IDS:
                vm_type = "template"
            elif "windows" in name or vmid == WINDOWS_VM_ID:
                vm_type = "windows"
            else:
                vm_type = "linux"
            ip = "-" if vm_type == "template" else vm_ip(vmid)
            row = {"vmid": vmid, "name": name, "type": vm_type, "status": status}
            vms.append({**row, "run_id": run_id, "ip": ip})

    return vms


def linux_run_cleanup_script(vmid: int, run_id: str) -> str:
    """Remove only a destroyed Linux run's firewall table and last-run bridge."""
    if not LAB_VM_ID_MIN <= vmid <= LAB_VM_ID_MAX or vmid in LINUX_RESERVED_IDS:
        msg = "VMID is outside the disposable Linux range"
        raise ValueError(msg)
    if not re.fullmatch(r"[0-9a-f]{16}", run_id):
        msg = "invalid lab run ID"
        raise ValueError(msg)
    script = (
        "set -euo pipefail\nexec 9>/run/lock/ra8-lab-ci-vmbr19.lock\nflock -x 9\nvmid=@VMID@\n"
        "table=@TABLE@\nstate_dir=/run/ra8-lab-ci\nstate=$state_dir/vmbr19.state\nbridge=vmbr19\n"
        'if qm config "$vmid" >/dev/null 2>&1; then\n    echo \'refusing to remove a run firewall '
        'table while its VM still exists\' >&2\n    exit 1\nfi\n[[ "$table" =~ '
        "^ra8_lab_ci_[0-9a-f]{16}$ ]] || { echo 'invalid run firewall table' >&2; exit 1; }\n[[ -d "
        '"$state_dir" && ! -L "$state_dir" && "$(stat -c %u "$state_dir")" == 0 && "$(stat -c %a '
        '"$state_dir")" == 700 ]] || { echo \'refusing Linux lab cleanup without its trusted state '
        'directory\' >&2; exit 1; }\n[[ -f "$state" && ! -L "$state" && "$(stat -c %u "$state")" =='
        ' 0 && "$(stat -c %a "$state")" == 600 ]] || { echo \'refusing Linux lab cleanup without '
        "its trusted state marker' >&2; exit 1; }\nread -r old_forward saved_gateway saved_subnet "
        '<"$state"\n[[ ("$old_forward" == 0 || "$old_forward" == 1) && "$saved_gateway" == '
        '@GATEWAY@ && "$saved_subnet" == @SUBNET@ ]] || {\n    echo \'refusing Linux lab '
        'cleanup with a mismatched state marker\' >&2; exit 1; }\nif nft list table ip "$table" '
        '>/dev/null 2>&1; then\n    nft delete table ip "$table"\nfi\nother_tables=$(nft list '
        'tables | awk \'$1 == "table" && $2 == "ip" && '
        '$3 ~ /^ra8_lab_ci_[0-9a-f]{16}$/ {print $3}\')\n'
        "children=$(ip -o link show master \"$bridge\" 2>/dev/null | awk -F': ' '{print $2}')\nif"
        ' [[ -n "$other_tables" || -n "$children" ]]; then\n    echo \'Preserving shared vmbr19; '
        "other run tables or guest ports remain.'\n    exit 0\nfi\n[[ \"$(ip -o -4 addr show dev "
        '"$bridge" | awk \'NR == 1 {print $4}\')" == @GATEWAY@/24 &&\n   "$(ip -d link show dev '
        '"$bridge" | grep -c bridge)" -gt 0 ]] || {\n    echo \'refusing to remove an unexpected '
        'vmbr19\' >&2; exit 1; }\nip addr flush dev "$bridge" scope global\nip link set "$bridge" '
        'down\nip link delete "$bridge" type bridge\nsysctl -w "net.ipv4.ip_forward=$old_forward" '
        '>/dev/null\nrm -f -- "$state"\n'
    )
    return (
        script.replace("@VMID@", str(vmid))
        .replace("@TABLE@", f"ra8_lab_ci_{run_id}")
        .replace("@GATEWAY@", LAB_CI_GATEWAY)
        .replace("@SUBNET@", LAB_CI_SUBNET)
    )


def find_run_key(run_id: str) -> str | None:
    """Find the private key matching a given run_id or the newest run key."""
    tmp_dirs = sorted(
        Path(tempfile.gettempdir()).glob("ra8-lab-ci.*"), key=os.path.getmtime, reverse=True
    )
    if run_id:
        for d in tmp_dirs:
            pub_key = d / "id_ed25519.pub"
            if pub_key.is_file():
                try:
                    with pub_key.open(encoding="utf-8") as f:
                        if run_id in f.read():
                            priv_key = d / "id_ed25519"
                            if priv_key.is_file():
                                return str(priv_key)
                except OSError:
                    continue

    # Fallback to the newest run key
    for d in tmp_dirs:
        priv_key = d / "id_ed25519"
        if priv_key.is_file():
            return str(priv_key)

    return None


def build_source_archive(output_path: str) -> int:
    """Package working tree including tracked and untracked files into tarball."""
    temp_dir = tempfile.mkdtemp(prefix="ra8-lab-src-")
    stage_dir = Path(temp_dir) / "stage"
    stage_dir.mkdir(parents=True, exist_ok=True)
    stage = str(stage_dir)
    try:
        # 1. Archive committed HEAD
        p1 = subprocess.Popen(  # noqa: S603 -- fixed git archive argv
            ["git", "-C", str(REPO_ROOT), "archive", "--format=tar", "HEAD"],  # noqa: S607 -- git from PATH
            stdout=subprocess.PIPE,
        )
        subprocess.run(  # noqa: S603 -- fixed tar extraction argv
            ["tar", "-xpf", "-", "-C", stage],  # noqa: S607 -- tar from PATH
            stdin=p1.stdout,
            check=True,
        )
        if p1.stdout:
            p1.stdout.close()
        p1.wait()

        # 2. Apply unstaged git diff
        diff = subprocess.run(  # noqa: S603 -- fixed git diff argv
            ["git", "-C", str(REPO_ROOT), "diff", "--no-ext-diff", "--binary", "HEAD"],  # noqa: S607 -- git from PATH
            capture_output=True,
            check=False,
        )
        if diff.stdout:
            p = subprocess.Popen(  # noqa: S603 -- fixed git apply argv
                ["git", "-C", stage, "apply", "--binary", "--whitespace=nowarn"],  # noqa: S607 -- git from PATH
                stdin=subprocess.PIPE,
            )
            p.communicate(input=diff.stdout)

        # 3. Copy untracked files
        untracked = subprocess.run(  # noqa: S603 -- fixed git ls-files argv
            ["git", "-C", str(REPO_ROOT), "ls-files", "--others", "--exclude-standard", "-z"],  # noqa: S607 -- git from PATH
            capture_output=True,
            check=True,
        )
        for raw_path in untracked.stdout.split(b"\0"):
            if not raw_path:
                continue
            path = raw_path.decode("utf-8", errors="replace")
            src_file = REPO_ROOT / path
            dst_file = stage_dir / path
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            if src_file.is_file():
                shutil.copy2(src_file, dst_file)

        # 4. Tar the staged directory into output_path
        subprocess.run(  # noqa: S603 -- fixed tar archive creation argv
            ["tar", "--format=ustar", "--exclude=._*", "-cf", output_path, "-C", stage, "."],  # noqa: S607 -- tar from PATH
            env=dict(os.environ, COPYFILE_DISABLE="1"),
            check=True,
        )
        return Path(output_path).stat().st_size
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def windows_credential_present() -> bool:
    """Report whether the Proxmox host holds the Windows lab credential.

    Runs a test on the host that answers with an exit status only. Nothing in
    the command reads, prints, or transports the value, so a false answer and a
    true answer differ by one bit and by nothing else.
    """
    probe = (
        f"sudo -n test -f {WINDOWS_CREDENTIAL_FILE} && sudo -n test -s {WINDOWS_CREDENTIAL_FILE} "
        f"&& sudo -n test -O {WINDOWS_CREDENTIAL_FILE} && "
        f'[ "$(sudo -n stat -c %a {WINDOWS_CREDENTIAL_FILE})" = 600 ]'
    )
    completed = subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
        ["ssh", "-o", "BatchMode=yes", "-o", "RequestTTY=no", SSH_ALIAS, probe],  # noqa: S607 -- ssh from PATH
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return completed.returncode == 0


def check_windows_credential() -> int:
    """Gate a Windows run on the credential being in place, without reading it."""
    if os.environ.get(WINDOWS_CREDENTIAL_ENV):
        sys.stderr.write(
            f"error: {WINDOWS_CREDENTIAL_ENV} is set in this shell's environment.\n  The lab "
            "credential is no longer carried in the environment: a value there is\n  readable "
            "from the process table and survives in shell history and crash dumps.\n  Unset it, "
            f"and place the value on {SSH_ALIAS} at {WINDOWS_CREDENTIAL_FILE}.\n"
        )
        return 1
    if not windows_credential_present():
        sys.stderr.write(
            f"error: Windows lab credential not present on {SSH_ALIAS}.\n  Expected a non-empty "
            f"root-owned file at {WINDOWS_CREDENTIAL_FILE}, mode 0600.\n  Create it on the host "
            "as root, for example:\n    install -d -m 700 -o root -g root "
            f"{Path(WINDOWS_CREDENTIAL_FILE).parent}\n    install -m 600 -o root -g root "
            f"/dev/null {WINDOWS_CREDENTIAL_FILE}\n    # then write the value into "
            f"{WINDOWS_CREDENTIAL_FILE} from a root editor\n"
        )
        return 1
    print(f"    Windows lab credential: present on {SSH_ALIAS} (value not read)")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    """Start CI execution asynchronously on the Proxmox server."""
    profile = args.profile.lower()
    if profile not in ("linux", "windows"):
        sys.stderr.write(f"error: profile must be 'linux' or 'windows', got '{profile}'\n")
        return 1

    try:
        vmid, guest_ip = (
            linux_vm_identity(os.environ.get("RA8_LAB_LINUX_VM_ID", str(LAB_DEFAULT_LINUX_VM_ID)))
            if profile == "linux"
            else (WINDOWS_VM_ID, vm_ip(WINDOWS_VM_ID))
        )
    except ValueError as err:
        sys.stderr.write(f"error: {err}\n")
        return 1

    if profile == "windows":
        print(f"==> Checking the Windows lab credential on {SSH_ALIAS}...")
        credential_status = check_windows_credential()
        if credential_status != 0:
            return credential_status

    run_id = os.urandom(8).hex()
    tar_path = Path(tempfile.gettempdir()) / f"ra8-lab-{profile}-{run_id}.tar"
    args.run_id = run_id
    args.vmid = vmid

    print(f"==> Packaging local workspace for {profile} CI (including uncommitted changes)...")
    size_bytes = build_source_archive(str(tar_path))
    print(f"    Payload packaged: {size_bytes / (1024 * 1024):.1f} MB")

    print(f"==> Uploading payload and runner to Proxmox host ({SSH_ALIAS})...")
    paths = run_paths(profile, run_id, vmid)
    remote_dir = paths["run_dir"]
    remote_log_dir = f"/var/log/ra8-lab/{profile}"
    runner_script = SCRIPT_DIR / "proxmox_lab_server_runner.sh"
    runner_remote = paths["runner"]

    setup_cmd = (
        f'sudo install -d -m 0750 -o "$(whoami)" -g "$(id -gn)" {shlex.quote(remote_dir)} '
        f"&& sudo install -d -m 0750 {shlex.quote(remote_log_dir)}"
    )
    subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
        ["ssh", "-o", "BatchMode=yes", SSH_ALIAS, setup_cmd],  # noqa: S607 -- ssh from PATH
        check=True,
    )

    # PVE's restricted SSH service intermittently stalls the SFTP-backed
    # scp implementation during large uploads. Use the legacy SCP protocol
    # for these two controller-to-host transfers instead.
    subprocess.run(  # noqa: S603 -- fixed scp argv, no shell
        ["scp", "-O", "-q", str(tar_path), f"{SSH_ALIAS}:{paths['archive']}"],  # noqa: S607 -- scp from PATH
        check=True,
    )
    subprocess.run(  # noqa: S603 -- fixed scp argv, no shell
        ["scp", "-O", "-q", str(runner_script), f"{SSH_ALIAS}:{runner_remote}"],  # noqa: S607 -- scp from PATH
        check=True,
    )
    with contextlib.suppress(OSError):
        tar_path.unlink()

    keep_str = "true" if getattr(args, "keep", False) else "false"
    launch_cmd = (
        f"sudo -n chmod +x {shlex.quote(runner_remote)} && (sudo -n nohup /bin/bash -p "
        f"{shlex.quote(runner_remote)} {profile} {run_id} {shlex.quote(paths['archive'])} "
        f"{keep_str} {vmid} {shlex.quote(guest_ip)} </dev/null >/dev/null 2>&1 &)"
    )
    subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
        ["ssh", "-o", "BatchMode=yes", SSH_ALIAS, launch_cmd],  # noqa: S607 -- ssh from PATH
        check=True,
    )

    print(f"==> {profile.capitalize()} CI run started on {SSH_ALIAS} (run_id: {run_id})")
    print(f"    • Guest VMID/address:  {vmid} / {guest_ip}")
    print(f"    • Stream this run:     just infra::lab::logs {profile} {run_id}")
    print("    • Check status:        just infra::lab::status")
    print(f"    • Stop/cancel:         just infra::lab::stop {profile}")
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    """Stream live CI logs from the Proxmox server with safe non-killing Ctrl+C detach."""
    profile = getattr(args, "profile", "linux").lower()
    if profile not in {"linux", "windows"}:
        sys.stderr.write("error: profile must be 'linux' or 'windows'\n")
        return 1
    run_id = getattr(args, "run_id", None)
    if not run_id:
        run_id = None
        find_cmd = (
            f"sudo find /var/log/ra8-lab/{profile} -maxdepth 1 -type f -name '*.log' "
            "-printf '%T@ %f\\n' | sort -rn | head -n 1 | awk '{print $2}'"
        )
        listing = subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
            ["ssh", "-o", "BatchMode=yes", SSH_ALIAS, find_cmd],  # noqa: S607 -- ssh from PATH
            capture_output=True,
            text=True,
            check=False,
        )
        log_name = listing.stdout.strip()
        run_id = log_name[:-4] if log_name.endswith(".log") else ""
    if not re.fullmatch(r"[0-9a-f]{16}", run_id or ""):
        sys.stderr.write("error: no matching run log found, or run ID is invalid\n")
        return 1
    log_file = run_paths(profile, run_id, LAB_DEFAULT_LINUX_VM_ID)["log"]
    print(f"==> Attaching to {profile} CI log stream on {SSH_ALIAS}...")
    print("    (Press Ctrl+C at any time to detach without stopping the CI run)\n")

    remote_tail = (
        f"sudo test -f {shlex.quote(log_file)} || {{ echo 'No log file found for run {run_id}.'; "
        f"exit 1; }}; sudo tail -n 50 -f {shlex.quote(log_file)}"
    )
    tail_cmd = ["ssh", "-t", "-o", "LogLevel=ERROR", SSH_ALIAS, remote_tail]
    try:
        proc = subprocess.run(tail_cmd, check=False)  # noqa: S603 -- fixed ssh argv, no shell
    except KeyboardInterrupt:
        print("\n^C\n==> Detached from log stream.")
        print("    The CI run is still executing on the server!")
        print(f"    • Re-attach logs:  just infra::lab::logs {profile} {run_id}")
        print("    • Check status:   just infra::lab::status")
        print(f"    • Stop/cancel:    just infra::lab::stop {profile}")
        return 0
    else:
        return proc.returncode


def cmd_ci(args: argparse.Namespace) -> int:
    """Start CI execution on Proxmox and automatically attach to live logs."""
    rc = cmd_start(args)
    if rc != 0:
        return rc
    return cmd_logs(args)


def cmd_status(args: argparse.Namespace) -> int:
    """Show current status of background CI jobs on Proxmox."""
    print(f"=== Proxmox Lab CI Status ({SSH_ALIAS}) ===")
    status_script = (
        "\n    for profile in linux windows; do\n      found=0\n      for status_file in "
        '"/var/log/ra8-lab/$profile/"*.status; do\n        [[ -f "$status_file" ]] || continue'
        '\n        found=1\n        run_id="${status_file##*/}"\n        run_id="${run_id%.status}"'
        '\n        pid_file="/var/log/ra8-lab/$profile/$run_id.pid"\n        '
        'log_file="/var/log/ra8-lab/$profile/$run_id.log"\n        status="$(cat "$status_file" '
        '2>/dev/null || echo UNKNOWN)"\n        if [[ -f "$pid_file" ]]; then\n          pid="$(cat'
        ' "$pid_file" 2>/dev/null || true)"\n          if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 '
        '"$pid" 2>/dev/null; then\n            status="RUNNING (PID: $pid)"\n          elif [[ '
        '"$status" == RUNNING ]]; then\n            status="STALE (runner PID is no longer active)"'
        '\n          fi\n        elif [[ "$status" == RUNNING ]]; then\n          status="STALE '
        '(runner PID file is absent)"\n        fi\n        echo "${profile^^} $run_id: $status"'
        '\n        if [[ -f "$log_file" ]]; then\n          echo "  Last output: $(tail -n 1 '
        '"$log_file")"\n        fi\n      done\n      [[ "$found" == 1 ]] || echo "${profile^^}: '
        'IDLE (no run records)"\n    done\n    '
    )
    _ssh_bash_script(status_script)
    print()
    cmd_list(args)
    return 0


def _stop_profile(profile: str, run_id: str | None) -> None:
    """Terminate matching background runner PID(s) for a single profile on Proxmox."""
    print(f"==> Stopping {profile} CI background runner on {SSH_ALIAS}...")
    stop_script = (
        f'\n        for pid_file in "/var/log/ra8-lab/{profile}/"*.pid; do\n'
        '          [[ -f "$pid_file" ]] || continue\n'
        f'          if [[ -n "{run_id or ""}" && '
        f'"${{pid_file##*/}}" != "{run_id or ""}.pid" ]]; then continue; fi\n'
        '          run_id="${pid_file##*/}"\n          run_id="${run_id%.pid}"\n'
        f'          status_file="/var/log/ra8-lab/{profile}/$run_id.status"\n'
        '          pid=$(cat "$pid_file" 2>/dev/null || true)\n'
        '          if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then\n'
        '            kill "$pid" 2>/dev/null || true\n            for _ in {1..15}; do\n'
        '              kill -0 "$pid" 2>/dev/null || break\n              sleep 1\n'
        '            done\n            kill -9 "$pid" 2>/dev/null || true\n          fi\n'
        '          rm -f "$pid_file"\n          if [[ -f "$status_file" ]] && '
        '[[ "$(cat "$status_file" 2>/dev/null)" == "RUNNING" ]]; then\n'
        "            printf 'FAILED\\n' > \"$status_file\"\n          fi\n        done\n        "
    )
    _ssh_bash_script(stop_script)


def cmd_stop(args: argparse.Namespace) -> int:
    """Stop running CI job(s) on Proxmox and tear down the environment."""
    target = getattr(args, "profile", "all").lower()
    run_id = getattr(args, "run_id", None)
    if target not in {"all", "", "linux", "windows"}:
        sys.stderr.write("error: profile must be 'linux', 'windows', or 'all'\n")
        return 1
    profiles = ["linux", "windows"] if target in ("all", "") else [target]
    if run_id and not re.fullmatch(r"[0-9a-f]{16}", run_id):
        sys.stderr.write("error: run ID must be exactly 16 lowercase hexadecimal characters\n")
        return 1

    for profile in profiles:
        _stop_profile(profile, run_id)

    # Destroy only the requested profile's VM(s). Passing the original
    # namespace here would default cmd_destroy() to "all" because stop's
    # argument is named `profile`, not `target`.
    destroy_target = run_id or target
    cmd_destroy(argparse.Namespace(target=destroy_target))
    print("==> Stopped and cleaned up.")
    return 0


def cmd_list(_args: argparse.Namespace) -> int:
    """List active or preserved 9000-series lab VMs on Proxmox."""
    vms = get_active_vms()
    if not vms:
        print("No 9000-series lab VMs currently found on Proxmox.")
        return 0

    print(f"{'VMID':<6} {'TYPE':<8} {'STATUS':<10} {'IP':<15} {'RUN ID':<18} {'NAME'}")
    print("-" * 75)
    for vm in vms:
        print(
            f"{vm['vmid']:<6} {vm['type']:<8} {vm['status']:<10} "
            f"{vm['ip']:<15} {vm['run_id'] or 'unknown':<18} {vm['name']}"
        )
    return 0


def _match_ssh_target(running_vms: list[dict[str, Any]], target: str) -> dict[str, Any] | None:
    """Find a running lab VM by numeric VMID, profile type, or run ID prefix."""
    try:
        target_vmid = int(target)
        for v in running_vms:
            if v["vmid"] == target_vmid:
                return v
    except ValueError:
        pass

    target_lower = target.lower()
    for v in running_vms:
        if v["type"] == target_lower or (v["run_id"] and v["run_id"].startswith(target_lower)):
            return v
    return None


def _prompt_ssh_vm(running_vms: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Select the sole running VM or prompt the operator when several are active."""
    if len(running_vms) == 1:
        return running_vms[0]

    print("Multiple running lab VMs detected:")
    for idx, v in enumerate(running_vms, 1):
        print(f"  [{idx}] VM {v['vmid']} ({v['type']}) - IP: {v['ip']} - Run: {v['run_id']}")

    if not sys.stdin.isatty():
        return running_vms[0]

    try:
        choice = input(f"Select VM [1-{len(running_vms)}] (default 1): ").strip()
        idx = int(choice) if choice else 1
        if 1 <= idx <= len(running_vms):
            return running_vms[idx - 1]
        sys.stderr.write("error: invalid selection\n")
    except (ValueError, EOFError, KeyboardInterrupt):
        sys.stderr.write("\nSelection aborted.\n")
    return None


def _build_remote_key_ssh_cmd(
    remote_key: str,
    user: str,
    ip: str,
    remaining_cmd: list[str],
) -> str:
    """Build the hypervisor-side sudo ssh command with guest args shell-quoted."""
    ssh_cmd = (
        f"ssh -i {shlex.quote(remote_key)} "
        "-o BatchMode=yes -o StrictHostKeyChecking=no "
        "-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "
        f"{shlex.quote(f'{user}@{ip}')}"
    )
    if remaining_cmd:
        ssh_cmd += f" {shlex.quote(shlex.join(remaining_cmd))}"
    return f"sudo {ssh_cmd}"


def _exec_remote_key_ssh(selected_vm: dict[str, Any], remaining_cmd: list[str]) -> int:
    """Connect to the selected VM using the run key stored on the Proxmox host."""
    run_id = selected_vm["run_id"]
    if not re.fullmatch(r"[0-9a-f]{16}", run_id):
        sys.stderr.write(f"error: no valid run ID is available for VM {selected_vm['vmid']}\n")
        return 1
    remote_key = f"/var/lib/ra8-lab/{selected_vm['type']}/{run_id}/id_ed25519"
    remote_key_check = f"sudo test -f {shlex.quote(remote_key)}"
    probe = subprocess.run(  # noqa: S603 -- fixed ssh argv, no shell
        ["ssh", "-o", "BatchMode=yes", SSH_ALIAS, remote_key_check],  # noqa: S607 -- ssh from PATH
        check=False,
    )
    if probe.returncode == 0:
        ip = selected_vm["ip"]
        user = "Administrator" if selected_vm["type"] == "windows" else DEFAULT_USER
        remote_cmd = _build_remote_key_ssh_cmd(remote_key, user, ip, remaining_cmd)
        os.execvp(  # noqa: S606 -- replacing the process hands the terminal to interactive ssh
            "ssh",  # noqa: S607 -- ssh from PATH
            ["ssh", "-t", SSH_ALIAS, remote_cmd],
        )
        return 0

    sys.stderr.write(f"error: could not find an SSH key for run '{selected_vm['run_id']}'.\n")
    return 1


def cmd_ssh(args: argparse.Namespace) -> int:
    """Connect to a running Proxmox lab VM over SSH."""
    try:
        all_vms = get_active_vms(strict=True)
    except subprocess.CalledProcessError:
        return 1
    running_vms = [v for v in all_vms if v["status"] == "running"]

    if not running_vms:
        sys.stderr.write("error: no running lab VMs found on Proxmox.\n")
        return 1

    target = args.target
    remaining_cmd = args.command
    selected_vm: dict[str, Any] | None = None

    if target:
        selected_vm = _match_ssh_target(running_vms, target)
        if not selected_vm:
            if len(running_vms) == 1:
                selected_vm = running_vms[0]
                remaining_cmd = [target, *remaining_cmd]
            else:
                sys.stderr.write(f"error: ambiguous or unknown VM target '{target}'.\n")
                sys.stderr.write("Available VMs:\n")
                for v in running_vms:
                    sys.stderr.write(f"  - VM {v['vmid']} ({v['type']}, run {v['run_id']})\n")
                return 1
    else:
        selected_vm = _prompt_ssh_vm(running_vms)
        if not selected_vm:
            return 1

    key_path = find_run_key(selected_vm["run_id"])
    if not key_path:
        return _exec_remote_key_ssh(selected_vm, remaining_cmd)

    ip = selected_vm["ip"]
    vmid = selected_vm["vmid"]
    user = "Administrator" if selected_vm["type"] == "windows" else DEFAULT_USER
    print(f"Connecting to VM {vmid} ({selected_vm['type']} @ {ip})...", file=sys.stderr)

    proxy = f"ProxyCommand=ssh -o BatchMode=yes {SSH_ALIAS} nc {ip} 22"
    ssh_args = ["ssh", "-i", key_path, "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no"]
    ssh_args += ["-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", proxy]
    ssh_args += [f"{user}@{ip}", *remaining_cmd]

    os.execvp(  # noqa: S606 -- replacing the process hands the terminal to interactive ssh
        "ssh",  # noqa: S607 -- ssh from PATH
        ssh_args,
    )
    return 0


def _select_destroy_targets(all_vms: list[dict[str, Any]], target: str) -> list[dict[str, Any]]:
    """Filter active non-template VMs matching a destroy target selector."""
    if target in ("", "all"):
        return [v for v in all_vms if v["type"] != "template"]
    try:
        target_vmid = int(target)
    except ValueError:
        target_lower = target.lower()
        non_tpl = [v for v in all_vms if v["type"] != "template"]
        return [
            v
            for v in non_tpl
            if v["type"] == target_lower or (v["run_id"] and v["run_id"].startswith(target_lower))
        ]
    return [v for v in all_vms if v["vmid"] == target_vmid and v["type"] != "template"]


def _destroy_single_vm(vm: dict[str, Any]) -> int:
    """Stop and purge one lab VM and run per-VM Linux network cleanup when applicable."""
    vmid = vm["vmid"]
    print(f"Tearing down VM {vmid} ({vm['name']})...")
    run_id = vm["run_id"]
    if vm["type"] == "linux" and not re.fullmatch(r"[0-9a-f]{16}", run_id):
        sys.stderr.write(f"error: refusing to destroy Linux VM {vmid} without a valid run ID\n")
        return 1
    remote_cmd = (
        f"\n            set -euo pipefail\n            if qm status {vmid} >/dev/null 2>&1; then\n"
        f"                config=$(qm config {vmid})\n                name=$(awk -F': ' "
        '\'$1 == "name" {print substr($0, index($0, ": ") + 2); exit}\' <<<"$config")\n'
        f'                [[ "$name" == {shlex.quote(vm["name"])} ]] || '
        "{ echo 'refusing to destroy a VM whose name changed' >&2; exit 1; }\n"
        "                description=$(awk -F': ' "
        '\'$1 == "description" {print substr($0, index($0, ": ") + 2); exit}\' <<<"$config")\n'
        f'                [[ "$description" == *{shlex.quote("RA8_LAB_RUN=" + run_id)}* ]] || '
        "{ echo 'refusing to destroy a VM without its lab run marker' >&2; exit 1; }\n"
        f"                qm stop {vmid} >/dev/null 2>&1 || true\n"
        "                for _ in {1..30}; do\n"
        f'                    [[ "$(qm status {vmid} | awk \'{{print $2}}\')" == "stopped" ]] '
        "&& break\n                    sleep 1\n                done\n"
        f'                [[ "$(qm status {vmid} | awk \'{{print $2}}\')" == "stopped" ]] || '
        "{ echo 'VM did not stop; refusing to destroy it' >&2; exit 1; }\n"
        f"                qm set {vmid} --protection 0 >/dev/null\n"
        f"                qm destroy {vmid} --purge 1 >/dev/null\n"
        f"                if qm config {vmid} >/dev/null 2>&1; then\n"
        "                    echo 'VM still exists after destroy' >&2\n"
        "                    exit 1\n                fi\n            fi\n            "
    )
    destroy_rc = _ssh_bash_script(remote_cmd)
    if destroy_rc != 0:
        sys.stderr.write(f"error: failed to destroy lab VM {vmid}\n")
        return destroy_rc
    if vm["type"] != "linux":
        return 0
    network_rc = _ssh_bash_script(linux_run_cleanup_script(vmid, run_id))
    if network_rc != 0:
        sys.stderr.write(f"error: failed to clean up network for lab VM {vmid}\n")
        return network_rc
    return 0


def _cleanup_lab_network() -> int:
    """Remove shared lab bridges and nftables tables when no lab VMs remain."""
    print("Cleaning up lab bridges (vmbr8, vmbr19), nftables, and host routes...")
    net_cleanup = (
        "\n        set -euo pipefail\n        state_dir=/run/ra8-lab-ci\n        "
        'state=$state_dir/vmbr19.state\n        restore_forward=""\n        if ip link show vmbr19 '
        '>/dev/null 2>&1; then\n            [[ -d "$state_dir" && ! -L "$state_dir" && "$(stat -c '
        '%u "$state_dir")" == 0 && "$(stat -c %a "$state_dir")" == 700 ]] || {\n                '
        "echo 'refusing vmbr19 cleanup without its trusted lifecycle directory' >&2; exit 1;"
        '\n            }\n            [[ -f "$state" && ! -L "$state" && "$(stat -c %u "$state")" '
        '== 0 && "$(stat -c %a "$state")" == 600 ]] || {\n                echo \'refusing vmbr19 '
        "cleanup without its trusted lifecycle marker' >&2; exit 1;\n            }\n            "
        'read -r restore_forward saved_gateway saved_subnet <"$state"\n            '
        '[[ ("$restore_forward" == 0 || "$restore_forward" == 1) && '
        '"$saved_gateway" == @GATEWAY@ && "$saved_subnet" == @SUBNET@ ]] || {\n'
        "                echo 'refusing vmbr19 cleanup with a mismatched lifecycle marker' >&2; "
        "exit 1;\n            }\n"
        '            [[ "$(ip -o -4 addr show dev vmbr19 | awk \'{print $4}\')" == '
        '"@GATEWAY@/24" &&\n'
        '               "$(ip -d link show dev vmbr19 | grep -c bridge)" -gt 0 ]] || {\n'
        "                echo 'refusing vmbr19 cleanup because its address or link type changed' "
        ">&2; exit 1;\n            }"
        '\n        elif [[ -e "$state" || -L "$state" ]]; then\n            echo \'refusing cleanup'
        " with a stale vmbr19 lifecycle marker' >&2; exit 1;\n        fi\n        for br in vmbr8 "
        'vmbr19; do\n            if ip link show "$br" >/dev/null 2>&1; then\n                '
        "children=\"$(ip -o link show master \"$br\" 2>/dev/null | awk -F': ' '{print $2}')\""
        '\n                [[ -z "$children" ]] || { echo "refusing to remove $br with attached '
        'ports: $children" >&2; exit 1; }\n                ip addr flush dev "$br" scope global '
        '>/dev/null 2>&1 || true\n                ip link delete "$br" type bridge >/dev/null 2>&1 '
        "|| true\n            fi\n        done\n        for table in $(nft list tables 2>/dev/null "
        "| awk '$1 == \"table\" && $3 ~ /^ra8_lab_ci_/ {print $3}'); do\n            nft delete "
        'table ip "$table" >/dev/null 2>&1 || true\n        done\n        if [[ -n '
        '"$restore_forward" ]]; then\n            sysctl -w "net.ipv4.ip_forward=$restore_forward" '
        '>/dev/null\n            rm -f -- "$state"\n        fi\n        '
    )
    cleanup_rc = _ssh_bash_script(
        net_cleanup.replace("@GATEWAY@", LAB_CI_GATEWAY).replace("@SUBNET@", LAB_CI_SUBNET)
    )
    if cleanup_rc != 0:
        sys.stderr.write(f"error: Proxmox lab network cleanup failed (exit {cleanup_rc})\n")
        return cleanup_rc
    return 0


def cmd_destroy(args: argparse.Namespace) -> int:
    """Tear down matching non-template lab VMs and clean up lab network state."""
    target = getattr(args, "target", "all")
    try:
        all_vms = get_active_vms(strict=True)
    except subprocess.CalledProcessError:
        return 1
    target_vms = _select_destroy_targets(all_vms, target)

    if not target_vms:
        print(
            f"No matching lab VMs found for target '{target}'. "
            "Cleaning network and temporary files."
        )
        if target not in ("", "all"):
            print("No guest matched the requested target; preserving lab network state.")
            return 0
    else:
        for vm in target_vms:
            rc = _destroy_single_vm(vm)
            if rc != 0:
                return rc

    # Clean up network if all lab VMs destroyed
    try:
        remaining = [v for v in get_active_vms(strict=True) if v["type"] != "template"]
    except subprocess.CalledProcessError:
        return 1
    if not remaining:
        cleanup_rc = _cleanup_lab_network()
        if cleanup_rc != 0:
            return cleanup_rc

    # Clean matching local run dirs
    for d in Path(tempfile.gettempdir()).glob("ra8-lab-ci.*"):
        with contextlib.suppress(OSError):
            shutil.rmtree(d, ignore_errors=True)

    print("Cleanup complete.")
    return 0


def _expect_value_error(fn: Callable[[int | str], object], arg: int | str, label: str) -> None:
    """Assert fn(arg) raises ValueError in selftest."""
    try:
        fn(arg)
    except ValueError:
        return
    raise AssertionError(label)


def _run_selftest() -> None:
    """Run internal unit checks for VM identity, path layout, and cleanup guards."""
    for vmid, exp in ((9002, "12"), (9099, "109"), (9021, "31")):
        _require(vm_ip(vmid) == f"{LAB_CI_ADDRESS_PREFIX}{exp}", "vm_ip")
    _require(vm_ip(WINDOWS_VM_ID) == WINDOWS_GUEST_IP, "windows vm_ip")
    _require(linux_vm_identity("9002") == (9002, f"{LAB_CI_ADDRESS_PREFIX}12"), "linux_vm_identity")
    rid = "aaaaaaaaaaaaaaaa"
    pa = run_paths("linux", rid, LAB_DEFAULT_LINUX_VM_ID)
    pb = run_paths("linux", "bbbbbbbbbbbbbbbb", 9003)
    keys = ("run_dir", "archive", "runner", "log", "status", "pid")
    _require(all(pa[k] != pb[k] for k in keys) and pa["lock"] != pb["lock"], "distinct run paths")
    _require(run_paths("linux", rid, LAB_DEFAULT_LINUX_VM_ID)["lock"] == pa["lock"], "same lock")
    _require(not set(pa.values()) & set(pb.values()), "disjoint path sets")
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="subcommand", required=True)
    lp = sub.add_parser("logs")
    lp.add_argument("profile", nargs="?", default="linux", choices=["linux", "windows"])
    lp.add_argument("run_id", nargs="?")
    _require(parser.parse_args(["logs"]).run_id is None, "default logs run_id")
    _require(parser.parse_args(["logs", "linux", ""]).run_id == "", "empty logs run_id")
    _require(parser.parse_args(["logs", "linux", rid]).run_id == rid, "explicit logs run_id")
    sp = sub.add_parser("stop")
    sp.add_argument("profile", nargs="?", default="all")
    sp.add_argument("run_id", nargs="?")
    _require(parser.parse_args(["stop", "linux", rid]).run_id == rid, "explicit stop run_id")
    for bad_str in ("9000", "9001", "9010", "9011", "9012", "9100", "09002"):
        _expect_value_error(
            linux_vm_identity, bad_str, f"accepted protected/out-of-range VMID {bad_str}"
        )
    for bad_int in (9000, 9001, 9011, 9012, 9100):
        _expect_value_error(vm_ip, bad_int, f"accepted protected/out-of-range VMID {bad_int}")
    act = linux_network_cleanup_action
    _require(act(other_run_tables=True, bridge_ports=True) == "preserve", "preserve tables+ports")
    _require(act(other_run_tables=False, bridge_ports=True) == "preserve", "preserve ports")
    _require(act(other_run_tables=True, bridge_ports=False) == "preserve", "preserve tables")
    _require(act(other_run_tables=False, bridge_ports=False) == "remove", "remove when idle")
    cs = linux_run_cleanup_script(9002, "0123456789abcdef")
    _require('nft delete table ip "$table"' in cs, "cleanup table")
    _require("other_tables=$(nft list tables" in cs, "cleanup other tables")
    _require('ip link delete "$bridge" type bridge' in cs, "cleanup bridge")
    bash_bin = shutil.which("bash")
    if bash_bin is not None:
        syntax = subprocess.run(  # noqa: S603 -- resolved bash binary validating generated script
            [bash_bin, "-n"], input=cs, capture_output=True, text=True, check=False
        )
        _require(syntax.returncode == 0, f"cleanup bash -n failed: {syntax.stderr}")
    cmd = ["echo", "$(id); rm -rf /"]
    key = "/var/lib/ra8-lab/linux/0123456789abcdef/id_ed25519"
    quoted = _build_remote_key_ssh_cmd(key, DEFAULT_USER, "198.51.100.12", cmd)
    _require(shlex.quote(shlex.join(cmd)) in quoted, "quoted guest cmd")
    for bad_int in (9000, 9001, 9010, 9011, 9012, 9100):
        _expect_value_error(
            lambda v: linux_run_cleanup_script(int(v), "0123456789abcdef"),
            bad_int,
            f"generated Linux cleanup for protected/out-of-range VMID {bad_int}",
        )
    print("proxmox_lab_manage.py --selftest: PASS")


def _build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for Proxmox lab subcommands."""
    parser = argparse.ArgumentParser(description="Proxmox Lab CI & VM Management")
    sp = parser.add_subparsers(dest="subcommand", required=True)
    profiles = ["linux", "windows"]
    sp.add_parser("list", help="List active or preserved lab VMs")
    for name, text in (
        ("ci", "Run CI on Proxmox and stream live logs"),
        ("start", "Start CI in background on Proxmox"),
    ):
        sub = sp.add_parser(name, help=text)
        sub.add_argument("profile", nargs="?", default="linux", choices=profiles, help="CI profile")
        sub.add_argument("--keep", action="store_true", help="Keep VM after run finishes")
    logs_p = sp.add_parser("logs", help="Stream live CI logs from Proxmox")
    logs_p.add_argument("profile", nargs="?", default="linux", choices=profiles, help="CI profile")
    logs_p.add_argument("run_id", nargs="?", help="specific run ID")
    sp.add_parser("status", help="Show status of running background CI jobs on Proxmox")
    stop_p = sp.add_parser("stop", help="Stop and cancel active CI run(s) on Proxmox")
    stop_p.add_argument("profile", nargs="?", default="all", help="linux, windows, or all")
    stop_p.add_argument("run_id", nargs="?", help="specific run ID to stop")
    destroy_p = sp.add_parser("destroy", help="Tear down preserved lab VMs and network")
    destroy_p.add_argument("target", nargs="?", default="all", help="VM ID, type, or 'all'")
    sweep_p = sp.add_parser("sweep-orphans", help="Sweep .tfstate-free guests in pool ra8-tf-lab")
    sweep_p.add_argument("--dry-run", action="store_true", help="Report matches only")
    sweep_p.add_argument("target", nargs="?", default="all", help="VMID or ID prefix")
    return parser


def cmd_sweep_orphans(args: argparse.Namespace) -> int:
    """Sweep stranded .tfstate-free runner VMs using marker validation."""
    return proxmox_lab_orphans.sweep_orphans(
        SSH_ALIAS,
        getattr(args, "target", "all"),
        dry_run=bool(getattr(args, "dry_run", False)),
        cleanup_network_fn=_cleanup_lab_network,
        has_remaining_guests_fn=lambda: any(
            v["type"] != "template" for v in get_active_vms(strict=True)
        ),
    )


def _dispatch(args: argparse.Namespace) -> int:
    """Dispatch parsed CLI arguments to the matching subcommand handler."""
    handlers = {"list": cmd_list, "ci": cmd_ci, "start": cmd_start, "logs": cmd_logs,
                "status": cmd_status, "stop": cmd_stop, "ssh": cmd_ssh, "destroy": cmd_destroy,
                "sweep-orphans": cmd_sweep_orphans}
    return handlers[args.subcommand](args)


def main() -> None:
    """Parse CLI arguments and dispatch the selected Proxmox lab command."""
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        _run_selftest()
        return
    if len(sys.argv) > 1 and sys.argv[1] == "ssh":
        target = sys.argv[SSH_TARGET_ARG_INDEX] if len(sys.argv) > SSH_TARGET_ARG_INDEX else ""
        command = sys.argv[SSH_COMMAND_ARG_INDEX:] if len(sys.argv) > SSH_COMMAND_ARG_INDEX else []
        args = argparse.Namespace(subcommand="ssh", target=target, command=command)
        sys.exit(cmd_ssh(args))

    parser = _build_parser()
    args = parser.parse_args()
    sys.exit(_dispatch(args))


if __name__ == "__main__":
    main()
