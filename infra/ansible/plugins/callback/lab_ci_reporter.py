# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Ansible stdout callback plugin that displays live guest metrics during async polls."""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Mapping

try:
    from ansible import constants as ansible_constants
    from ansible.plugins.callback.default import CallbackModule as DefaultCallback
except ImportError:
    if __name__ != "__main__":
        raise
    ansible_constants = None
    DefaultCallback = object

MAX_TCP_PORT = 65535

DOCUMENTATION = (
    "\n"
    "    name: lab_ci_reporter\n"
    "    type: stdout\n"
    "    short_description: Disposable CI runner stdout reporter with live guest metrics\n"
    "    description:\n"
    "        - Extends the default Ansible stdout callback with real-time guest "
    "system metrics (load, cpu, ram, disk) during async polling.\n"
    "    extends_documentation_fragment:\n"
    "        - default_callback\n"
    "        - result_format_callback\n"
    "    requirements:\n"
    "        - set as stdout in configuration\n"
)


def _build_metrics_ssh_cmd(hvars: Mapping[str, object], host_name: str) -> list[str] | None:
    """Build a bounded, option-injection-safe SSH probe argv for one guest host."""
    raw_host = hvars.get("ansible_host", host_name)
    ansible_host = str(raw_host).strip() if raw_host is not None else ""
    if not ansible_host or ansible_host.startswith("-") or any(c.isspace() for c in ansible_host):
        return None
    raw_port = hvars.get("ansible_port", 22)
    try:
        port = int(str(raw_port))
    except ValueError:
        return None
    if not 1 <= port <= MAX_TCP_PORT:
        return None
    raw_user = hvars.get("ansible_user")
    ansible_user = str(raw_user).strip() if raw_user is not None else ""
    if ansible_user.startswith("-") or any(c.isspace() for c in ansible_user):
        return None
    key_file = hvars.get("ansible_ssh_private_key_file") or hvars.get(
        "ansible_private_key_file"
    )
    shell_type = str(hvars.get("ansible_shell_type", "")).lower()

    ssh_cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=3",
        "-p",
        str(port),
    ]
    if key_file:
        ssh_cmd.extend(["-i", str(key_file)])

    target = f"{ansible_user}@{ansible_host}" if ansible_user else ansible_host
    ssh_cmd.extend(["--", target])

    if "powershell" in shell_type:
        win_cmd = (
            "powershell.exe -NoProfile -NonInteractive -Command "
            '"$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; '
            "$tot = if ($os) { [math]::Round($os.TotalVisibleMemorySize/1MB,1) }"
            " else { 0 }; "
            "$free = if ($os) { [math]::Round($os.FreePhysicalMemory/1MB,1) } else { 0 }; "
            "$used = [math]::Round($tot - $free, 1); "
            "$rp = if ($tot -gt 0) { [math]::Round($used/$tot*100) } else { 0 }; "
            "$d = Get-PSDrive C -ErrorAction SilentlyContinue; "
            "$fd = if ($d) { [math]::Round($d.Free/1GB, 1) } else { 0 }; "
            "$td = if ($d) { [math]::Round(($d.Used+$d.Free)/1GB, 1) } else { 0 }; "
            "$dp = if ($td -gt 0) { [math]::Round($fd/$td*100) } else { 0 }; "
            "$cpu = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue"
            " | Measure-Object -Property LoadPercentage -Average).Average; "
            "$cpus = [Environment]::ProcessorCount; "
            "$load = if ($cpu) { '{0:N2}' -f ($cpu * $cpus / 100) } else { '0.00' }; "
            "$top = (Get-Process | Where-Object { $_.Name -notin @('Idle', 'System',"
            " 'svchost', 'powershell', 'sshd', 'WmiPrvSE', 'sihost', 'taskhostw') }"
            " | Sort-Object CPU -Descending | Select-Object -First 1).Name; "
            "$task = if ($top) { ' | active: ' + $top } else { '' }; "
            "Write-Host ('load: [{0}] | cpu: {1}% | ram: {2}G/{3}G ({4}%)"
            " | disk: {5}G free ({6}%){7}'"
            ' -f $load, $cpu, $used, $tot, $rp, $fd, $dp, $task)"'
        )
        ssh_cmd.append(win_cmd)
    else:
        linux_cmd = (
            "python3 -c '"
            "import os,time,shutil,subprocess; "
            'l = ", ".join(f"{x:.2f}" for x in os.getloadavg()); '
            't,u,f = shutil.disk_usage("/"); '
            'm = {k.rstrip(":"): int(v) for k, v in'
            ' (x.split()[:2] for x in open("/proc/meminfo"))}; '
            'tot = m.get("MemTotal", 0) / 1048576; '
            'av = m.get("MemAvailable", 0) / 1048576; '
            "used = tot - av; "
            "rp = (used / tot * 100) if tot else 0; "
            'c1 = [int(x) for x in open("/proc/stat").readline().split()[1:5]]; '
            "time.sleep(0.05); "
            'c2 = [int(x) for x in open("/proc/stat").readline().split()[1:5]]; '
            "db = (c2[0] + c2[1] + c2[2]) - (c1[0] + c1[1] + c1[2]); "
            "dt = sum(c2) - sum(c1); "
            'cpu = f"{(db / dt * 100):.0f}%" if dt > 0 else "0%"; '
            'top_cmd = subprocess.run("ps -eo comm --sort=-pcpu | awk'
            ' \\"NR>1 && !/^(ps|python3|awk|sshd|systemd|kworker|bash|sh|init|tmux)/'
            ' {print; exit}\\"", shell=True, capture_output=True,'
            " text=True).stdout.strip(); "
            'task = f" | active: {top_cmd}" if top_cmd else ""; '
            'print(f"load: [{l}] | cpu: {cpu} | ram: {used:.1f}G/{tot:.1f}G ({rp:.0f}%)'
            ' | disk: {f/1073741824:.1f}G free ({f/t*100:.0f}%){task}")'
            "'"
        )
        ssh_cmd.append(linux_cmd)

    return ssh_cmd


def _format_async_poll_message(
    host: str, result_data: Mapping[str, object], metrics: object
) -> str:
    """Format one async-poll status line with optional guest metrics."""
    jid = result_data.get("ansible_job_id")
    started = result_data.get("started")
    finished = result_data.get("finished")
    base = f"ASYNC POLL on {host}: jid={jid} started={started} finished={finished}"
    return f"{base} | {metrics}" if metrics else base


class CallbackModule(DefaultCallback):
    """Display live guest metrics during async polling and retry output."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "lab_ci_reporter"

    def _sample_guest_metrics(self, result: object) -> str | None:
        try:
            host_obj = getattr(result, "_host", None)
            if not host_obj:
                return None
            hvars = (
                host_obj.get_vars()
                if hasattr(host_obj, "get_vars")
                else getattr(host_obj, "vars", {})
            )
            host_name = host_obj.get_name() if hasattr(host_obj, "get_name") else ""
            ssh_cmd = _build_metrics_ssh_cmd(
                hvars if isinstance(hvars, Mapping) else {}, host_name
            )
            if ssh_cmd is None:
                return None
            proc = subprocess.run(  # noqa: S603 -- fixed ssh argv and metric probe, no local shell
                ssh_cmd,
                capture_output=True,
                text=True,
                timeout=8.0,
                check=False,
            )
            if proc.returncode == 0:
                out = proc.stdout.strip()
                return out or None
        except Exception as exc:  # noqa: BLE001 -- best-effort metrics; any failure must not break polling
            self._display.vvv(f"lab_ci_reporter: guest metrics unavailable: {exc}")
        return None

    def v2_runner_on_async_poll(self, result: object) -> None:
        """Display async polling status along with live guest system metrics."""
        host_obj = getattr(result, "_host", None)
        host = (
            host_obj.get_name()
            if host_obj is not None and hasattr(host_obj, "get_name")
            else "unknown"
        )
        raw_result = getattr(result, "_result", None)
        result_data = raw_result if isinstance(raw_result, Mapping) else {}
        metrics = result_data.get("system_metrics") or self._sample_guest_metrics(result)
        msg = _format_async_poll_message(host, result_data, metrics)
        color = ansible_constants.COLOR_DEBUG if ansible_constants is not None else None
        self._display.display(msg, color=color)

    def v2_runner_retry(self, result: object) -> None:
        """Expose incremental Windows guest log output during until retries."""
        super().v2_runner_retry(result)
        result_data = getattr(result, "result", None)
        if result_data is None:
            result_data = getattr(result, "_result", {})
        host_obj = getattr(result, "host", None) or getattr(result, "_host", None)
        host = host_obj.get_name() if host_obj is not None else "unknown"
        for stream in ("stdout_lines", "stderr_lines"):
            lines = result_data.get(stream) or []
            for line in lines:
                self._display.display(f"[{host} ci {stream}] {line}")


def _selftest() -> list[str]:
    """Verify SSH probe command safety, port validation, and async-poll formatting."""
    failures: list[str] = []
    linux_cmd = _build_metrics_ssh_cmd(
        {"ansible_host": "guest.example.test", "ansible_port": 2222, "ansible_user": "ci"},
        "guest",
    )
    if linux_cmd is None or "--" not in linux_cmd or "ci@guest.example.test" not in linux_cmd:
        failures.append(f"_build_metrics_ssh_cmd failed on valid Linux host: {linux_cmd!r}")
    ps_cmd = _build_metrics_ssh_cmd(
        {"ansible_host": "win.example.test", "ansible_shell_type": "powershell"},
        "win",
    )
    if ps_cmd is None or not ps_cmd[-1].startswith("powershell.exe"):
        failures.append("_build_metrics_ssh_cmd failed to select PowerShell probe")

    for bad_vars, label in (
        ({"ansible_host": "-oProxyCommand=id"}, "option-injected host"),
        ({"ansible_host": "guest.example.test", "ansible_user": "-bad"}, "option-injected user"),
        ({"ansible_host": "guest.example.test", "ansible_port": "bad"}, "non-numeric port"),
        ({"ansible_host": "guest.example.test", "ansible_port": 70000}, "out-of-range port"),
        ({"ansible_host": ""}, "empty host"),
    ):
        if _build_metrics_ssh_cmd(bad_vars, "") is not None:
            failures.append(f"_build_metrics_ssh_cmd accepted {label}")

    msg = _format_async_poll_message(
        "box", {"ansible_job_id": "j1", "started": 1, "finished": 0}, "cpu: 5%"
    )
    if msg != "ASYNC POLL on box: jid=j1 started=1 finished=0 | cpu: 5%":
        failures.append(f"_format_async_poll_message drifted: {msg!r}")

    class _StubDisplay:
        def __init__(self) -> None:
            self.lines: list[str] = []

        def display(self, text: str, color: object = None) -> None:
            _ = color
            self.lines.append(text)

        def vvv(self, text: str) -> None:
            self.lines.append(text)

    class _StubResult:
        _host = None
        _result = "not-a-dict"

    plugin = CallbackModule()
    plugin._display = _StubDisplay()
    plugin.v2_runner_on_async_poll(_StubResult())
    if not plugin._display.lines or "ASYNC POLL on unknown:" not in plugin._display.lines[0]:
        failures.append("v2_runner_on_async_poll crashed or drifted on missing host/dict")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run lab_ci_reporter SSH-probe and async-poll self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or load this Ansible callback plugin)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"lab_ci_reporter: {failure}", file=sys.stderr)
        return 1
    print("lab_ci_reporter.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
