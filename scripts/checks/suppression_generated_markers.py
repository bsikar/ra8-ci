# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Canonical generated/file-size waiver grammar shared by both gates."""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from suppression_catalog import ownership
from suppression_model import Finding, Suppression

HEAD_SCAN_LINES = 40
_COMMENT = r"(?:#|//|/\*+|\*)"
_GENERATED_RE = re.compile(
    rf"^\s*{_COMMENT}\s*@generated\s+by\s+"
    r"(?P<generator>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)\s+"
    r"(?P<reason>\S.*?)\s*(?:\*/)?\s*$",
    re.IGNORECASE,
)
_FILE_SIZE_RE = re.compile(rf"^\s*{_COMMENT}\s*FILE-SIZE-OK\s*:\s*(?P<reason>\S.*?)\s*(?:\*/)?\s*$")
_GENERATED_HINT_RE = re.compile(rf"^\s*{_COMMENT}\s*@generated\b", re.IGNORECASE)
_FILE_SIZE_HINT_RE = re.compile(rf"^\s*{_COMMENT}\s*FILE-SIZE-OK\b", re.IGNORECASE)


@dataclass(frozen=True)
class HeadWaiver:
    """One canonical head marker and its bound provenance."""

    line: int
    kind: str
    generator: str
    reason: str


def parse_head_waivers(text: str) -> tuple[list[HeadWaiver], list[Finding]]:
    """Parse exact standalone comment markers in the first forty lines."""
    waivers: list[HeadWaiver] = []
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines()[:HEAD_SCAN_LINES], start=1):
        generated = _GENERATED_RE.fullmatch(raw)
        file_size = _FILE_SIZE_RE.fullmatch(raw)
        if generated is not None:
            generator = generated.group("generator")
            normalized = PurePosixPath(generator)
            if normalized.is_absolute() or ".." in normalized.parts:
                findings.append(
                    Finding("malformed-generated-marker", "unsafe generator path", line=line_no)
                )
                continue
            reason = generated.group("reason").strip()
            if not _substantive_reason(reason):
                findings.append(
                    Finding(
                        "non-substantive-waiver-reason",
                        "generated marker rationale must contain a letter or digit",
                        line=line_no,
                    )
                )
            else:
                waivers.append(HeadWaiver(line_no, "generated", generator, reason))
        elif file_size is not None:
            reason = file_size.group("reason").strip()
            if not _substantive_reason(reason):
                findings.append(
                    Finding(
                        "non-substantive-waiver-reason",
                        "file-size rationale must contain a letter or digit",
                        line=line_no,
                    )
                )
            else:
                waivers.append(HeadWaiver(line_no, "file-size", "", reason))
        elif _GENERATED_HINT_RE.match(raw) or _FILE_SIZE_HINT_RE.match(raw):
            findings.append(
                Finding(
                    "malformed-generated-marker",
                    "directive-like waiver does not match the canonical standalone grammar",
                    line=line_no,
                )
            )
    if len(waivers) > 1:
        findings.append(
            Finding(
                "duplicate-file-size-waiver",
                "a file head may carry only one generated/file-size waiver",
                line=waivers[1].line,
            )
        )
    return waivers, findings


def _substantive_reason(reason: str) -> bool:
    """Reject empty and punctuation/delimiter-only waiver rationales."""
    return any(character.isalnum() for character in reason)


def effective_head_waiver(
    text: str,
    *,
    tracked_paths: frozenset[str] | None = None,
    artifact_path: str = "",
) -> tuple[HeadWaiver | None, list[Finding]]:
    """Return the sole valid waiver, rejecting untracked generated provenance."""
    waivers, findings = parse_head_waivers(text)
    if len(waivers) != 1:
        return None, findings
    waiver = waivers[0]
    if waiver.kind == "generated" and artifact_path and waiver.generator == artifact_path:
        findings.append(
            Finding(
                "self-generated-provenance",
                "generated artifact must name a distinct generator",
                line=waiver.line,
            )
        )
        return None, findings
    if waiver.kind == "generated" and not _has_substantive_generated_body(text):
        findings.append(
            Finding(
                "generated-marker-without-body",
                "generated marker has no substantive generated body",
                line=waiver.line,
            )
        )
        return None, findings
    if (
        waiver.kind == "generated"
        and tracked_paths is not None
        and waiver.generator not in tracked_paths
    ):
        findings.append(
            Finding(
                "untracked-generated-provenance",
                f"generator is not tracked: {waiver.generator}",
                line=waiver.line,
            )
        )
        return None, findings
    return waiver, findings


def _has_substantive_generated_body(text: str) -> bool:
    """Require code/data beyond blank lines and standalone comment prose."""
    without_blocks = _without_block_comments(text)
    for raw in without_blocks.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//", "*")):
            continue
        return True
    return False


def _without_block_comments(text: str) -> str:
    """Remove closed or unterminated C block comments without executing a lexer."""
    parts: list[str] = []
    cursor = 0
    while cursor < len(text):
        start = text.find("/*", cursor)
        if start < 0:
            parts.append(text[cursor:])
            break
        parts.append(text[cursor:start])
        end = text.find("*/", start + 2)
        if end < 0:
            break
        cursor = end + 2
    return "".join(parts)


def _same_file_identity(artifact: Path, generator: Path) -> bool:
    """Return whether two resolved paths name one filesystem object."""
    if artifact == generator:
        return True
    try:
        artifact_stat = artifact.stat()
        generator_stat = generator.stat()
    except OSError:
        return False
    return (artifact_stat.st_dev, artifact_stat.st_ino) == (
        generator_stat.st_dev,
        generator_stat.st_ino,
    )


def _has_symlink_component(repo_root: Path, generator_rel: str) -> bool:
    """Return whether any directory or leaf component of generator_rel is a symlink."""
    current = repo_root
    for part in PurePosixPath(generator_rel).parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _generator_identity_finding(
    artifact: Path, generator_rel: str, repo_root: Path
) -> Finding | None:
    """Reject symlinked, missing, out-of-repo, nonregular, and self-identical generators."""
    generator = repo_root / generator_rel
    if _has_symlink_component(repo_root, generator_rel):
        return Finding(
            "symlinked-generated-provenance",
            f"generator must be a regular repository file, not a symlink: {generator_rel}",
        )
    try:
        resolved = generator.resolve(strict=True)
        resolved.relative_to(repo_root.resolve(strict=True))
        regular = resolved.is_file()
    except (OSError, ValueError):
        resolved = None
        regular = False
    if resolved is None or not regular:
        return Finding(
            "missing-generated-provenance",
            f"generator is not a regular repository file: {generator_rel}",
        )
    try:
        resolved_artifact = artifact.resolve()
    except OSError:
        resolved_artifact = artifact
    if _same_file_identity(resolved_artifact, resolved):
        return Finding(
            "self-generated-provenance",
            f"generator and artifact share one file identity: {generator_rel}",
        )
    return None


def generated_records(
    path: str,
    text: str,
    tracked_paths: frozenset[str],
    repo_root: Path,
) -> tuple[list[Suppression], list[Finding]]:
    """Inventory one canonical generated artifact, never marker prose/templates."""
    waiver, findings = effective_head_waiver(text, tracked_paths=tracked_paths, artifact_path=path)
    if waiver is None or waiver.kind != "generated":
        return [], [Finding(item.code, item.message, path, item.line) for item in findings]
    identity_problem = _generator_identity_finding(repo_root / path, waiver.generator, repo_root)
    if identity_problem is not None:
        findings.append(Finding(identity_problem.code, identity_problem.message, line=waiver.line))
        return [], [Finding(item.code, item.message, path, item.line) for item in findings]
    record = Suppression(
        path,
        waiver.line,
        1,
        "generated-artifact",
        "file-size",
        "generated-source",
        "@generated by",
        f"file:{path}",
        waiver.reason,
        f"generator:{waiver.generator}",
        ownership(path),
        (),
    )
    located = [Finding(item.code, item.message, path, item.line) for item in findings]
    return [record], located


def path_has_effective_waiver(
    path: Path,
    repo_root: Path,
    tracked_paths: frozenset[str],
) -> bool:
    """Apply the shared grammar for the file-size gate's real filesystem path."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    try:
        artifact_path = (
            path.resolve(strict=True).relative_to(repo_root.resolve(strict=True)).as_posix()
        )
    except ValueError:
        artifact_path = path.name
    except OSError:
        return False
    waiver, findings = effective_head_waiver(
        text, tracked_paths=tracked_paths, artifact_path=artifact_path
    )
    if waiver is None or findings:
        return False
    if waiver.kind == "file-size":
        return True
    return _generator_identity_finding(path, waiver.generator, repo_root) is None


def _selftest_grammar_cases() -> list[str]:
    """Verify head-waiver grammar, traversal, non-substantive, and duplicate rejection."""
    failures: list[str] = []
    waivers, findings = parse_head_waivers(
        "# @generated by scripts/gen.py table data\nVALUE = 1\n"
    )
    if len(waivers) != 1 or findings:
        failures.append(f"valid generated waiver rejected: {findings}")

    for label, text in (
        ("unsafe .. path", "# @generated by ../evil.py table\nVALUE = 1\n"),
        ("punctuation reason", "# @generated by scripts/gen.py ---\nVALUE = 1\n"),
        ("malformed marker", "# @generated broken\nVALUE = 1\n"),
        (
            "duplicate waiver",
            "# FILE-SIZE-OK: first reason\n# FILE-SIZE-OK: second reason\nX = 1\n",
        ),
    ):
        _, bad = parse_head_waivers(text)
        if not bad:
            failures.append(f"{label} produced no finding")

    waiver_no_body, f_no_body = effective_head_waiver(
        "# @generated by scripts/gen.py table\n/* only comment */\n"
    )
    if waiver_no_body is not None or not f_no_body:
        failures.append("comment-only generated artifact was accepted")

    waiver_self, f_self = effective_head_waiver(
        "# @generated by scripts/gen.py self\nX = 1\n",
        artifact_path="scripts/gen.py",
    )
    if waiver_self is not None or not f_self:
        failures.append("self-generated artifact path was accepted")
    return failures


def run_selftest() -> int:
    """Run offline generated/file-size waiver and symlink-provenance self-tests."""
    failures = _selftest_grammar_cases()
    with tempfile.TemporaryDirectory(prefix="ra8-gen-markers-") as raw:
        repo = Path(raw)
        (repo / "scripts/real").mkdir(parents=True)
        gen = repo / "scripts/real/gen.py"
        gen.write_text("# generator\n", encoding="ascii")
        art = repo / "scripts/out.py"
        art.write_text("# @generated by scripts/real/gen.py table\nX = 1\n", encoding="ascii")
        tracked = frozenset({"scripts/real/gen.py", "scripts/out.py", "scripts/linkdir/gen.py"})

        if not path_has_effective_waiver(art, repo, tracked):
            failures.append("valid tracked generated artifact was rejected")

        # Symlinked intermediate directory inside repo must be rejected.
        linkdir = repo / "scripts/linkdir"
        linkdir.symlink_to(repo / "scripts/real", target_is_directory=True)
        art_sym = repo / "scripts/out_sym.py"
        art_sym.write_text(
            "# @generated by scripts/linkdir/gen.py table\nX = 1\n", encoding="ascii"
        )
        if path_has_effective_waiver(art_sym, repo, tracked):
            failures.append("intermediate-directory symlink generator was accepted")

        # Direct leaf symlink generator must be rejected.
        leaf_link = repo / "scripts/real/leaf_link.py"
        leaf_link.symlink_to(gen)
        if _generator_identity_finding(art, "scripts/real/leaf_link.py", repo) is None:
            failures.append("leaf symlink generator was accepted")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("suppression_generated_markers.py --selftest: ALL PASS")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run suppression_generated_markers self-tests when invoked directly."""
    parser = argparse.ArgumentParser(description="Generated/file-size head-waiver parser.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-tests.")
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error(
            "--selftest is required when invoking suppression_generated_markers.py directly"
        )
    return run_selftest()


if __name__ == "__main__":
    raise SystemExit(main())
