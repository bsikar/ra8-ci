#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Print the review checklist for a catalog change in the working tree.

Reads catalog/tasks.json and the digest under it, compares the task set and
the contract rows against HEAD, and lists the things a reviewer checks before
approving a catalog change. The digest pin is the review boundary.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

MANIFEST = Path("catalog/tasks.json")
BUNDLED = Path("tools/ra8ci/catalog/tasks.json")


def _git(git: str, *args: str) -> str:
    return subprocess.run(  # noqa: S603 -- resolved Git executable and fixed argv
        [git, *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def main() -> int:
    """Compare the working catalog against the committed baseline."""
    git = shutil.which("git")
    if not git:
        print("Git is required to compare the task catalog", file=sys.stderr)
        return 1
    manifest = json.loads(MANIFEST.read_text())
    baseline = json.loads(_git(git, "show", "HEAD:catalog/tasks.json"))
    old = {task["name"] for task in baseline["tasks"]}
    new = {task["name"] for task in manifest["tasks"]}

    if old == new:
        print(f"  - task set unchanged ({len(new)} tasks)")
    else:
        print("  - tasks added or removed against HEAD:")
        for name in sorted(new - old):
            print(f"      + {name}")
        for name in sorted(old - new):
            print(f"      - {name}")

    rows = _git(git, "diff", "-U0", "--", str(MANIFEST))
    fields = ("scope", "tier", "os", "deadline_seconds", "board_policy")
    contract = [
        line for line in rows.splitlines()
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
        and any(f'"{key}"' in line for key in fields)
    ]
    if contract:
        print("  - changed scope, tier, OS, deadline or board-policy rows:")
        for line in contract:
            print(f"      {line}")
    else:
        print("  - no scope, tier, OS, deadline or board-policy row changed")

    programs = sorted({
        step["program"]
        for task in manifest["tasks"]
        for step in task.get("steps", [])
        if step.get("program", "").startswith("ra8ci:")
    })
    print("  - ra8ci tools the manifest names:")
    for program in programs:
        print(f"      {program}")

    if BUNDLED.exists() and BUNDLED.read_bytes() != MANIFEST.read_bytes():
        print(f"  - WARNING: {MANIFEST} and {BUNDLED} diverge; "
              "regenerate from the bundled manifest")

    print("  - the digest pin is the review boundary: a PR that changes tasks.json")
    print("    must carry the sha256.txt re-pin in the same change")
    print("  - a task naming a new ra8ci:<tool> needs that tool registered in the")
    print("    engine's reviewedToolPrograms and gate_dispatch in the same change")
    print("  - a removed task needs its runner leases and spool rows retired")
    return 0


if __name__ == "__main__":
    sys.exit(main())
