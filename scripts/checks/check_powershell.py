#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Gate: syntax & safety validation for tracked first-party PowerShell scripts.

Uses ``pwsh``'s native PowerShell AST parser when available, and always runs a
strict Python static syntax/hygiene validator (UTF-8 decoding, balanced braces /
brackets / parentheses outside strings and comments, closed single/double/here
strings, and refusal of unsafe dynamic ``Invoke-Expression`` / ``iex`` usage) so
Linux CI hosts without ``pwsh`` still catch syntax regressions and injection bugs.

Run::

    check_powershell.py              # validate every tracked *.ps1 file
    check_powershell.py --list-files # print scoped *.ps1 files
    check_powershell.py --selftest   # prove both-direction detection
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lint_targets import is_build_output_path

REPO_ROOT = Path(__file__).resolve().parents[2]
MIN_SCOPED_FILES = 1
PWSH_TIMEOUT_SECONDS = 30
UNSAFE_IEX_RE = re.compile(r"(?i)(?:^|[;&|(\s])(?:Invoke-Expression|iex)(?:\s|$)")


def _git_ls_ps1() -> list[str]:
    """Return tracked or non-ignored present ``*.ps1`` files inside the repo."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.ps1"],  # noqa: S607
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write("check_powershell.py: FATAL -- git ls-files failed\n")
        sys.exit(2)
    files = [
        rel
        for rel in proc.stdout.split("\0")
        if rel and not is_build_output_path(rel) and (REPO_ROOT / rel).is_file()
    ]
    return sorted(files)


def _strip_comments_and_strings(text: str, rel: str) -> tuple[str, list[str]]:
    """Strip PowerShell strings/comments while validating termination and quotes."""
    findings: list[str] = []
    out: list[str] = []
    lines = text.splitlines(keepends=True)
    idx = 0
    in_block_comment = False
    here_quote: str | None = None
    here_start = 0

    while idx < len(lines):
        line = lines[idx]
        lineno = idx + 1
        if here_quote is not None:
            if line.rstrip("\r\n") == f"{here_quote}@":
                here_quote = None
            out.append("\n")
            idx += 1
            continue
        cleaned, in_block_comment, opened_here, line_errs = _scan_line(
            line,
            lineno=lineno,
            rel=rel,
            in_block_comment=in_block_comment,
        )
        findings.extend(line_errs)
        out.append(cleaned)
        if opened_here is not None:
            here_quote = opened_here
            here_start = lineno
        idx += 1

    if here_quote is not None:
        findings.append(f"{rel}:{here_start}: unterminated PowerShell here-string @{here_quote}")
    if in_block_comment:
        findings.append(f"{rel}: unterminated PowerShell block comment <# ... #>")
    return "".join(out), findings


def _advance_quote(line: str, idx: int, quote: str) -> tuple[int, str | None]:
    """Advance one token inside a quoted PowerShell string."""
    ch = line[idx]
    nxt = line[idx + 1] if idx + 1 < len(line) else ""
    if quote == '"' and ch == "`" and idx + 1 < len(line):
        return idx + 2, quote
    if ch == quote:
        if nxt == quote:
            return idx + 2, quote
        return idx + 1, None
    return idx + 1, quote


def _scan_line(
    line: str,
    *,
    lineno: int,
    rel: str,
    in_block_comment: bool,
) -> tuple[str, bool, str | None, list[str]]:
    """Scan one PowerShell source line, removing comments/strings and flagging quote errors."""
    findings: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    in_quote: str | None = None
    opened_here: str | None = None

    while i < n:
        ch = line[i]
        nxt = line[i + 1] if i + 1 < n else ""
        if in_block_comment:
            close_comment = ch == "#" and nxt == ">"
            in_block_comment = not close_comment
            i += 2 if close_comment else 1
            continue
        if in_quote is not None:
            i, in_quote = _advance_quote(line, i, in_quote)
            continue
        if ch == "<" and nxt == "#":
            in_block_comment = True
            i += 2
            continue
        if ch == "#":
            break
        if ch == "@" and nxt in {"'", '"'} and not line[i + 2 :].strip():
            opened_here = nxt
            break
        if ch in {"'", '"'}:
            in_quote = ch
            buf.append(" ")
            i += 1
            continue
        buf.append(ch)
        i += 1

    if in_quote is not None:
        findings.append(f"{rel}:{lineno}: unterminated {in_quote} string literal")
    buf.append("\n")
    return "".join(buf), in_block_comment, opened_here, findings


def _check_balanced_delimiters(code: str, rel: str) -> list[str]:
    """Verify balanced ``{}``, ``()``, and ``[]`` across comment/string-stripped PowerShell."""
    pairs = {"}": "{", ")": "(", "]": "["}
    stack: list[tuple[str, int]] = []
    findings: list[str] = []
    for lineno, line in enumerate(code.splitlines(), start=1):
        for ch in line:
            if ch in "{([":
                stack.append((ch, lineno))
            elif ch in "})]":
                if not stack or stack[-1][0] != pairs[ch]:
                    findings.append(f"{rel}:{lineno}: unmatched closing {ch!r}")
                    return findings
                stack.pop()
    for opener, lineno in stack:
        findings.append(f"{rel}:{lineno}: unclosed {opener!r}")
    return findings


def validate_ps1_static(path: Path, rel: str) -> list[str]:
    """Run static UTF-8, quote, delimiter, and unsafe-IEX validation on one ``.ps1`` file."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"{rel}: cannot read as UTF-8: {exc}"]
    stripped, findings = _strip_comments_and_strings(text, rel)
    findings.extend(_check_balanced_delimiters(stripped, rel))
    for lineno, line in enumerate(stripped.splitlines(), start=1):
        if UNSAFE_IEX_RE.search(line):
            findings.append(f"{rel}:{lineno}: disallowed dynamic Invoke-Expression / iex call")
    return findings


def validate_ps1_pwsh(pwsh_bin: str, path: Path, rel: str) -> list[str]:
    """Run PowerShell's native AST parser when ``pwsh`` is installed."""
    script = (
        "$tokens = $null; $errors = $null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile("
        "$env:RA8_PS1_PATH, [ref]$tokens, [ref]$errors); "
        "foreach ($e in $errors) { "
        "Write-Output ($e.Extent.StartLineNumber.ToString() + ': ' + $e.Message) }; "
        "if ($errors.Count -gt 0) { exit 1 }"
    )
    env = {**os.environ, "RA8_PS1_PATH": str(path)}
    proc = subprocess.run(  # noqa: S603 -- resolved pwsh binary with fixed script
        [pwsh_bin, "-NoProfile", "-NonInteractive", "-Command", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=PWSH_TIMEOUT_SECONDS,
    )
    if proc.returncode == 0:
        return []
    lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    return [f"{rel}:{ln}" for ln in lines] or [f"{rel}: pwsh parser exited {proc.returncode}"]


def _selftest() -> int:
    """Prove both directions: rejects bad PowerShell, stays quiet on valid PowerShell."""
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        good = base / "good.ps1"
        good.write_text(
            "param([string]$Name = 'ok')\n"
            "$block = @'\nnot { balanced } inside here-string\n'@\n"
            "if ($Name -eq 'ok') { Write-Output \"hello $Name\" }\n",
            encoding="utf-8",
        )
        if validate_ps1_static(good, "good.ps1"):
            failures.append("false positive on valid PowerShell fixture")

        bad_brace = base / "bad_brace.ps1"
        bad_brace.write_text("if ($true) { Write-Output 'oops'\n", encoding="utf-8")
        if not validate_ps1_static(bad_brace, "bad_brace.ps1"):
            failures.append("missed unclosed brace in bad_brace.ps1")

        bad_quote = base / "bad_quote.ps1"
        bad_quote.write_text("Write-Output 'unterminated\n", encoding="utf-8")
        if not validate_ps1_static(bad_quote, "bad_quote.ps1"):
            failures.append("missed unterminated string in bad_quote.ps1")

        bad_iex = base / "bad_iex.ps1"
        bad_iex.write_text("Invoke-Expression $userInput\n", encoding="utf-8")
        if not validate_ps1_static(bad_iex, "bad_iex.ps1"):
            failures.append("missed Invoke-Expression in bad_iex.ps1")

        pwsh_bin = shutil.which("pwsh")
        if pwsh_bin is not None:
            if validate_ps1_pwsh(pwsh_bin, good, "good.ps1"):
                failures.append("pwsh false positive on valid PowerShell fixture")
            if not validate_ps1_pwsh(pwsh_bin, bad_brace, "bad_brace.ps1"):
                failures.append("pwsh missed unclosed brace in bad_brace.ps1")

    if failures:
        for msg in failures:
            sys.stderr.write(f"check_powershell.py --selftest FAIL: {msg}\n")
        return 1
    print("check_powershell.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for tracked PowerShell script validation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-files", action="store_true", help="Print scoped *.ps1 files")
    parser.add_argument("--selftest", action="store_true", help="Prove both-direction detection")
    parser.add_argument("--require-pwsh", action="store_true", help="Fail if pwsh is absent")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()
    files = _git_ls_ps1()
    if args.list_files:
        print("\n".join(files))
        return 0
    if len(files) < MIN_SCOPED_FILES:
        sys.stderr.write("check_powershell.py: FATAL -- no tracked *.ps1 files found\n")
        return 2

    pwsh_bin = shutil.which("pwsh")
    if args.require_pwsh and pwsh_bin is None:
        sys.stderr.write("check_powershell.py: ERROR -- pwsh not found on PATH\n")
        return 1

    findings: list[str] = []
    for rel in files:
        path = REPO_ROOT / rel
        findings.extend(validate_ps1_static(path, rel))
        if pwsh_bin is not None:
            findings.extend(validate_ps1_pwsh(pwsh_bin, path, rel))

    if findings:
        for item in findings:
            sys.stderr.write(f"{item}\n")
        return 1
    mode = "static + pwsh AST" if pwsh_bin else "static"
    print(f"check_powershell.py: clean ({len(files)} file(s), mode={mode}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
