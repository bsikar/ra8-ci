# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Ansible async_status action plugin that attaches live guest system metrics."""

from __future__ import annotations

import sys
from collections.abc import Mapping

try:
    from ansible.plugins.action import ActionBase
    from ansible.utils.vars import merge_hash
except ImportError:
    if __name__ != "__main__":
        raise

    class ActionBase:  # type: ignore[no-redef]
        """Minimal standalone stub used only for offline ``--selftest``."""

        def run(
            self,
            tmp: str | None = None,
            task_vars: dict[str, object] | None = None,
        ) -> dict[str, object]:
            """Return an empty result mapping."""
            _ = (tmp, task_vars)
            return {}

    def merge_hash(  # type: ignore[no-redef]
        base: dict[str, object],
        override: dict[str, object],
    ) -> dict[str, object]:
        """Return a shallow merged dictionary for standalone ``--selftest``."""
        merged = dict(base)
        merged.update(override)
        return merged


def _extract_stdout(result: object) -> str | None:
    """Return stripped stdout text from a low-level command result or ``None``."""
    if not isinstance(result, Mapping):
        return None
    raw = result.get("stdout")
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    return cleaned or None


class ActionModule(ActionBase):
    """Poll or clean up an async job and sample guest metrics while it runs."""

    def _get_async_dir(self) -> str:
        async_dir = self.get_shell_option("async_dir", default="~/.ansible_async")
        return self._remote_expand_user(async_dir)

    def _collect_linux_metrics(self) -> str | None:
        cmd = (
            'python3 -c "'
            "import os, time, shutil; "
            "try:\n"
            "    load = ', '.join(f'{x:.2f}' for x in os.getloadavg())\n"
            "except Exception:\n"
            "    load = 'N/A'\n"
            "try:\n"
            "    mem = {}\n"
            "    with open('/proc/meminfo') as f:\n"
            "        for l in f:\n"
            "            p = l.split()\n"
            "            if len(p) >= 2: mem[p[0].rstrip(':')] = int(p[1])\n"
            "    tot = mem.get('MemTotal', 0) / 1048576\n"
            "    avail = mem.get('MemAvailable', 0) / 1048576\n"
            "    used = tot - avail\n"
            "    pct = (used / tot * 100) if tot > 0 else 0\n"
            "    ram = f'{used:.1f}G/{tot:.1f}G ({pct:.0f}%)'\n"
            "except Exception:\n"
            "    ram = 'N/A'\n"
            "try:\n"
            "    total, used_d, free = shutil.disk_usage('/')\n"
            "    free_g = free / 1073741824\n"
            "    free_pct = (free / total * 100) if total > 0 else 0\n"
            "    disk = f'{free_g:.1f}G free ({free_pct:.0f}%)'\n"
            "except Exception:\n"
            "    disk = 'N/A'\n"
            "try:\n"
            "    with open('/proc/stat') as f:\n"
            "        c1 = [int(x) for x in f.readline().split()[1:5]]\n"
            "    time.sleep(0.05)\n"
            "    with open('/proc/stat') as f:\n"
            "        c2 = [int(x) for x in f.readline().split()[1:5]]\n"
            "    d_busy = (c2[0] + c2[1] + c2[2]) - (c1[0] + c1[1] + c1[2])\n"
            "    d_tot = sum(c2) - sum(c1)\n"
            "    cpu = f'{(d_busy / d_tot * 100):.0f}%' if d_tot > 0 else '0%'\n"
            "except Exception:\n"
            "    cpu = 'N/A'\n"
            "print(f'load: [{load}] | cpu: {cpu} | ram: {ram} | disk: {disk}')\n"
            '" 2>/dev/null'
        )
        res = self._low_level_execute_command(cmd, sudo=False)
        return _extract_stdout(res)

    def _collect_windows_metrics(self) -> str | None:
        cmd = (
            'powershell.exe -NoProfile -NonInteractive -Command "'
            "$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; "
            "$tot = if ($os) { [math]::Round($os.TotalVisibleMemorySize/1MB,1) } else { 0 }; "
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
            "Write-Host ('load: [{0}] | cpu: {1}% | ram: {2}G/{3}G ({4}%)"
            " | disk: {5}G free ({6}%)' -f $load, $cpu, $used, $tot, $rp, $fd, $dp)"
            '"'
        )
        res = self._low_level_execute_command(cmd, sudo=False)
        return _extract_stdout(res)

    def run(
        self,
        tmp: str | None = None,
        task_vars: dict[str, object] | None = None,
    ) -> dict[str, object]:
        """Execute async_status and attach guest metrics while the job is running."""
        results = super().run(tmp, task_vars)

        _validation_result, new_module_args = self.validate_argument_spec(
            argument_spec={
                "jid": {"type": "str", "required": True},
                "mode": {"type": "str", "choices": ["status", "cleanup"], "default": "status"},
            },
        )

        results["started"] = False
        results["finished"] = False
        results["stdout"] = ""
        results["stderr"] = ""
        results["stdout_lines"] = []
        results["stderr_lines"] = []

        jid = new_module_args["jid"]
        mode = new_module_args["mode"]

        results["ansible_job_id"] = jid
        async_dir = self._get_async_dir()
        log_path = self._connection._shell.join_path(async_dir, jid)

        if mode == "cleanup":
            results["erased"] = log_path
        else:
            results["results_file"] = log_path
            results["started"] = True

        new_module_args["_async_dir"] = async_dir
        results = merge_hash(
            results,
            self._execute_module(
                module_name="ansible.legacy.async_status",
                task_vars=task_vars,
                module_args=new_module_args,
            ),
        )

        for convert in ("started", "finished"):
            results[convert] = bool(results.get(convert, False))

        # If the job is active, sample live guest system metrics
        if results.get("started") and not results.get("finished"):
            try:
                shell_type = getattr(self._connection, "_shell", None)
                shell_name = getattr(shell_type, "SHELL_FAMILY", "") or getattr(
                    shell_type, "_SHELL_FAMILY", ""
                )
                if "powershell" in str(shell_name).lower():
                    metrics = self._collect_windows_metrics()
                else:
                    metrics = self._collect_linux_metrics()
                if metrics:
                    results["system_metrics"] = metrics
            except Exception as exc:  # noqa: BLE001 -- best-effort metrics; any failure must not break polling
                self._display.vvv(f"async_status: guest metrics unavailable: {exc}")

        return results


def _expect(condition: bool, message: str) -> None:
    """Raise ``AssertionError`` when a selftest expectation fails."""
    if not condition:
        raise AssertionError(message)


class _StubShell:
    """Minimal shell facade for offline ``ActionModule`` selftests."""

    def __init__(self, family: str) -> None:
        self.SHELL_FAMILY = family

    def join_path(self, *parts: str) -> str:
        return "/".join(part.rstrip("/") for part in parts)


class _StubConnection:
    """Minimal connection facade exposing ``_shell``."""

    def __init__(self, family: str) -> None:
        self._shell = _StubShell(family)


class _StubDisplay:
    """Capture verbose diagnostics emitted during best-effort metric probes."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def vvv(self, message: str) -> None:
        self.messages.append(message)


class _TestableActionModule(ActionModule):
    """Offline test harness for ``ActionModule``."""

    def __init__(
        self,
        *,
        family: str,
        module_args: dict[str, object],
        module_result: dict[str, object],
        cmd_result: object = None,
        cmd_error: Exception | None = None,
    ) -> None:
        self._connection = _StubConnection(family)
        self._display = _StubDisplay()
        self._module_args = module_args
        self._module_result = module_result
        self._cmd_result = cmd_result
        self._cmd_error = cmd_error
        self.executed_cmds: list[str] = []

    def get_shell_option(self, _option: str, default: str = "") -> str:
        return default

    def _remote_expand_user(self, path: str) -> str:
        return path.replace("~", "/home/ci")

    def validate_argument_spec(
        self,
        argument_spec: dict[str, object],
    ) -> tuple[None, dict[str, object]]:
        _ = argument_spec
        return None, dict(self._module_args)

    def _execute_module(
        self,
        *,
        module_name: str,
        task_vars: dict[str, object] | None,
        module_args: dict[str, object],
    ) -> dict[str, object]:
        _ = (module_name, task_vars, module_args)
        return dict(self._module_result)

    def _low_level_execute_command(self, cmd: str, *, sudo: bool = False) -> object:
        _ = sudo
        self.executed_cmds.append(cmd)
        if self._cmd_error is not None:
            raise self._cmd_error
        return self._cmd_result


def _run_selftest() -> int:
    """Verify list isolation, stdout parsing, and Linux/Windows/cleanup polling."""
    _expect(_extract_stdout(None) is None, "None result must yield None")
    _expect(_extract_stdout({"stdout": None}) is None, "None stdout must yield None")
    _expect(_extract_stdout({"stdout": "  \n "}) is None, "blank stdout must yield None")
    _expect(_extract_stdout({"stdout": " ok \n"}) == "ok", "stdout must strip whitespace")

    linux = _TestableActionModule(
        family="sh",
        module_args={"jid": "j1", "mode": "status"},
        module_result={"started": 1, "finished": 0},
        cmd_result={"stdout": "load: [0.10] | cpu: 5%\n"},
    )
    res_linux = linux.run()
    _expect(
        res_linux["stdout_lines"] is not res_linux["stderr_lines"],
        "stdout_lines and stderr_lines must not share one list",
    )
    _expect(res_linux["started"] is True and res_linux["finished"] is False, "bool flags")
    _expect(res_linux.get("system_metrics") == "load: [0.10] | cpu: 5%", "linux metrics")
    _expect(len(linux.executed_cmds) == 1 and "python3" in linux.executed_cmds[0], "linux cmd")

    win = _TestableActionModule(
        family="powershell",
        module_args={"jid": "j2", "mode": "status"},
        module_result={"started": 1, "finished": 0},
        cmd_result={"stdout": "load: [0.20] | cpu: 10%"},
    )
    res_win = win.run()
    _expect(res_win.get("system_metrics") == "load: [0.20] | cpu: 10%", "windows metrics")
    _expect("powershell.exe" in win.executed_cmds[0], "windows cmd")

    done = _TestableActionModule(
        family="sh",
        module_args={"jid": "j3", "mode": "status"},
        module_result={"started": 1, "finished": 1},
        cmd_result={"stdout": "unused"},
    )
    res_done = done.run()
    _expect("system_metrics" not in res_done and not done.executed_cmds, "finished skips probe")

    cleanup = _TestableActionModule(
        family="sh",
        module_args={"jid": "j4", "mode": "cleanup"},
        module_result={"erased": "/home/ci/.ansible_async/j4"},
    )
    res_clean = cleanup.run()
    _expect(res_clean["erased"] == "/home/ci/.ansible_async/j4", "cleanup sets erased")
    _expect(res_clean["started"] is False and not cleanup.executed_cmds, "cleanup skips probe")

    broken = _TestableActionModule(
        family="sh",
        module_args={"jid": "j5", "mode": "status"},
        module_result={"started": 1, "finished": 0},
        cmd_error=RuntimeError("probe failed"),
    )
    res_broken = broken.run()
    _expect("system_metrics" not in res_broken, "probe failure must be non-fatal")
    _expect(len(broken._display.messages) == 1, "probe failure should log vvv diagnostic")

    print("async_status selftest: PASS")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        raise SystemExit(_run_selftest())
    print("usage: async_status.py --selftest", file=sys.stderr)
    raise SystemExit(2)
