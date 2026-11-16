"""Replay the original independent inert review commands and retain outcomes."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent
ROOT = OUT.parent.parent.parent
CANDIDATE = OUT.parent / "1063am-storage-correction"
EXPECTED = "20b06e80a9bf9c18ef82d44e3107c06f79f90ec086bb32b282c9fc7a8f287a88"
HISTORICAL = Path(
    r"C:\Users\sikar\.t3\scratch\2026-10-22-pull-all-the-youtrack-tickets-1a40946c\audit\plane"
)


def sha(b: bytes) -> str:
    """Hash exact evidence bytes without newline conversion."""
    return hashlib.sha256(b).hexdigest()


def snapshot() -> dict:
    """Inventory the explicitly named candidate and public predecessors."""
    roots = (
        [CANDIDATE]
        + [OUT.parent / x for x in json.loads((CANDIDATE / "antecedents.json").read_bytes())]
        + [
            OUT.parent / x
            for x in json.loads((CANDIDATE / "previous-local-artifacts.json").read_bytes())
        ]
    )
    return {
        str(p.relative_to(ROOT)).replace("\\", "/"): sha(p.read_bytes())
        for root in roots
        for p in root.rglob("*")
        if p.is_file()
    }


before = snapshot()
if sha((CANDIDATE / "SHA256SUMS.json").read_bytes()) != EXPECTED:
    message = "candidate seal mismatch"
    raise RuntimeError(message)
results = []


def run(label: str, argv: list[str], cwd: Path = CANDIDATE) -> None:
    """Record one bounded command result without implying live acceptance."""
    p = subprocess.run(  # noqa: S603 -- fixed review argv assembled only below
        argv, cwd=cwd, capture_output=True, timeout=240, check=False
    )
    raw = p.stdout + p.stderr
    (OUT / (label + ".log")).write_bytes(raw)
    results.append(
        {
            "label": label,
            "argv": argv,
            "cwd": str(cwd),
            "exit_code": p.returncode,
            "output_sha256": sha(raw),
        }
    )
    print(label, p.returncode, raw.decode(errors="replace")[-220:], flush=True)


for optimized in (False, True):
    flags = ["-B"] + (["-O"] if optimized else [])
    tag = "optimized" if optimized else "normal"
    run("verify-" + tag, [sys.executable, *flags, "verify_package.py"])
    run("windows-" + tag, [sys.executable, *flags, "test_correction.py"])
run(
    "antecedents",
    [
        sys.executable,
        "-B",
        "verify_antecedents.py",
        "--root",
        str(HISTORICAL),
        "--local-root",
        str(OUT.parent),
    ],
)
linux = "/mnt/" + str(CANDIDATE)[0].lower() + str(CANDIDATE)[2:].replace("\\", "/")
control = (
    "/mnt/" + str(OUT)[0].lower() + str(OUT)[2:].replace("\\", "/") + "/independent_controls.py"
)
for optimized in (False, True):
    tag = "optimized" if optimized else "normal"
    flags = ["-B"] + (["-O"] if optimized else [])
    prefix = [
        "wsl.exe",
        "-d",
        "Ubuntu",
        "-u",
        "root",
        "--cd",
        linux,
        "--",
        "unshare",
        "--net",
        "--mount",
        "--propagation",
        "private",
        "--",
        "python3",
    ]
    run("linux-root-" + tag, prefix + flags + ["test_correction.py"])
    run("independent-" + tag, prefix + flags + [control, linux])
after = snapshot()
blobs = []
for name, want in before.items():
    p = subprocess.run(  # noqa: S603 -- fixed read-only Git query on trusted PATH
        [  # noqa: S607 -- trusted Git on the review host PATH
            "git",
            "show",
            "HEAD:" + name,
        ],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    blobs.append(
        {
            "path": name,
            "tracked_at_HEAD": p.returncode == 0,
            "working_sha256": want,
            "blob_sha256": sha(p.stdout) if p.returncode == 0 else None,
            "matches": p.returncode == 0 and sha(p.stdout) == want,
        }
    )
(OUT / "git-byte-check.json").write_text(json.dumps(blobs, indent=2) + "\n")
(OUT / "commands.json").write_text(json.dumps(results, indent=2) + "\n")
(OUT / "preservation.json").write_text(
    json.dumps(
        {
            "candidate_seal": EXPECTED,
            "before": before,
            "after": after,
            "unchanged": before == after,
        },
        indent=2,
    )
    + "\n"
)
if before != after or any(x["exit_code"] for x in results):
    raise SystemExit(1)
