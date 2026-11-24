#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Require download-to-file and SHA-256 verification for bootstrap installers."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(
    subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],  # noqa: S607 -- Git from PATH is intended
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
)

DOCKERFILE = ".devcontainer/Dockerfile"
PROVISION = "scripts/dev/provision_dev_box_toolchain.sh"
SHA_ARGS = (
    "SHELLCHECK_SHA256_X86_64",
    "SHELLCHECK_SHA256_AARCH64",
    "SHFMT_SHA256_AMD64",
    "SHFMT_SHA256_ARM64",
    "JUST_SHA256_X86_64",
    "JUST_SHA256_AARCH64",
    "HADOLINT_SHA256_X86_64",
    "HADOLINT_SHA256_ARM64",
)
ARM_SHA_ARGS = (
    "ARM_GCC_SHA256_X86_64",
    "ARM_GCC_SHA256_AARCH64",
    "ARM_GCC_SHA256_DARWIN_X86_64",
    "ARM_GCC_SHA256_DARWIN_ARM64",
)
ARM_RELEASE_RE = re.compile(r"^[0-9]+\.[0-9]+\.rel[1-9][0-9]*$")
MAC_DOCKER_ARG_READER = r"""{
  local name="$1" value
  if ! value="$(awk -v name="${name}" '
    function inspect_instruction(    body, line, lower, target) {
      line = logical
      sub(/^[[:blank:]]*/, "", line)
      lower = tolower(line)
      if (substr(lower, 1, 3) != "arg" ||
          substr(line, 4, 1) !~ /[[:blank:]]/) {
        return
      }
      body = substr(line, 5)
      sub(/^[[:blank:]]+/, "", body)
      target = "(^|[[:blank:]])" name "([=[:blank:]]|$)"
      if (body !~ target) {
        return
      }
      count++
      if (continued || index(body, name "=") != 1) {
        invalid = 1
        return
      }
      value = substr(body, length(name) + 2)
    }
    {
      physical = $0
      if (physical ~ /^[[:blank:]]*(#.*)?$/) {
        next
      }
      has_continuation = physical ~ /\\[[:blank:]]*$/
      if (has_continuation) {
        sub(/\\[[:blank:]]*$/, "", physical)
        logical = logical physical
        continued = 1
        next
      }
      logical = logical physical
      inspect_instruction()
      logical = ""
      continued = 0
    }
    END {
      if (logical != "") {
        invalid = 1
        inspect_instruction()
      }
      if (count != 1 || invalid) exit 2
      printf "%s", value
    }
  ' "${dockerfile}")"; then
    echo "ERROR: expected one canonical ARG ${name}=... in ${dockerfile}." >&2
    return 1
  fi
  printf '%s' "${value}"
}"""
TLS_FLAGS = "--proto '=https' --proto-redir '=https' --tlsv1.2"
DOCKER_DOWNLOAD_MARKER = {
    "shellcheck": f"curl {TLS_FLAGS} -fsSL -o /tmp/shellcheck.tar.xz",
    "shfmt": f"curl {TLS_FLAGS} -fsSL -o /tmp/shfmt",
    "just": f"curl {TLS_FLAGS} -fsSL -o /tmp/just.tar.gz",
    "hadolint": f"curl {TLS_FLAGS} -fsSL -o /tmp/hadolint",
}
TOOLS = ("shellcheck", "shfmt", "just", "hadolint")
ARCHIVE_TOOLS = ("shellcheck", "just")
DOCKER_VERIFY_MARKER = {
    "shellcheck": '"${scsha}" /tmp/shellcheck.tar.xz | sha256sum -c -',
    "shfmt": '"${shsha}" /tmp/shfmt | sha256sum -c -',
    "just": '"${justsha}" /tmp/just.tar.gz | sha256sum -c -',
    "hadolint": '"${hsha}" /tmp/hadolint | sha256sum -c -',
}
DOCKER_ARCHIVE_MEMBER = {
    "shellcheck": '"shellcheck-v${SHELLCHECK_VERSION}/shellcheck"',
    "just": "-C /tmp/just just",
}
PROVISION_ARCHIVE_MEMBER = {
    "shellcheck": '"shellcheck-v${version}/shellcheck"',
    "just": '-C "${tmp}/extract" just',
}
DOCKER_END = {
    "shellcheck": "# cmake-format",
    "shfmt": "# cmake-format",
    "just": "# hadolint",
    "hadolint": "# Create a non-root user",
}
PROVISION_END = {
    "shellcheck": "install_shfmt()",
    "shfmt": "install_hadolint()",
    "hadolint": "install_just()",
    "just": "install_doxygen()",
}


def _active(text: str) -> str:
    """Discard comment-only lines and join shell continuations."""
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    return re.sub(r"\\\n\s*", " ", code)


def _normalise_shell(text: str) -> str:
    """Collapse insignificant shell whitespace for exact statement checks."""
    return " ".join(_active(text).split())


def _unsafe_pipeline(text: str) -> bool:
    """Return whether downloaded bytes flow directly to a parser or shell."""
    active = _active(text)
    return bool(
        re.search(r"\bcurl\b[^\n;]*\|\s*(?:bash|sh|tar)\b", active)
        or re.search(r"\$\(\s*curl\b", active)
    )


def _section(text: str, start: str, end: str) -> str:
    """Return a required text section, or an empty string when anchors drift."""
    before, marker, rest = text.partition(start)
    del before
    if not marker:
        return ""
    body, marker, _after = rest.partition(end)
    return body if marker else ""


def _docker_instructions(text: str) -> tuple[tuple[str, bool], ...]:
    """Return Docker logical instructions and whether they used continuation."""
    instructions: list[tuple[str, bool]] = []
    logical = ""
    continued = False
    for physical in text.splitlines():
        if not physical.strip() or physical.lstrip().startswith("#"):
            continue
        match = re.search(r"\\[ \t]*$", physical)
        if match is not None:
            logical += physical[: match.start()]
            continued = True
            continue
        logical += physical
        instructions.append((logical, continued))
        logical = ""
        continued = False
    if logical:
        instructions.append((logical, True))
    return tuple(instructions)


def _docker_args(text: str, name: str) -> tuple[str | None, ...]:
    """Return every Docker ARG occurrence, marking non-canonical forms invalid."""
    values: list[str | None] = []
    target = re.compile(rf"(?:^|[ \t]){re.escape(name)}(?=$|[= \t])")
    instruction = re.compile(r"^[ \t]*(?i:ARG)[ \t]+(.*)$")
    for logical, continued in _docker_instructions(text):
        match = instruction.fullmatch(logical)
        if match is None:
            continue
        body = match.group(1).lstrip()
        if target.search(body) is None:
            continue
        prefix = f"{name}="
        if continued or not body.startswith(prefix):
            values.append(None)
            continue
        values.append(body[len(prefix) :])
    return tuple(values)


def _docker_arg(text: str, name: str) -> str | None:
    """Return a canonical Docker ARG only when it occurs exactly once."""
    values = _docker_args(text, name)
    return values[0] if len(values) == 1 and values[0] is not None else None


def _check_arm_docker_pins(text: str) -> list[str]:
    """Require exact-one, well-formed Arm release and digest ARGs."""
    findings: list[str] = []
    release_values = _docker_args(text, "ARM_GCC_RELEASE")
    if len(release_values) != 1 or release_values[0] is None:
        findings.append(f"{DOCKERFILE}: expected one canonical ARG ARM_GCC_RELEASE")
    elif ARM_RELEASE_RE.fullmatch(release_values[0]) is None:
        findings.append(f"{DOCKERFILE}: ARM_GCC_RELEASE must match N.N.relN")
    for name in ARM_SHA_ARGS:
        values = _docker_args(text, name)
        if len(values) != 1 or values[0] is None:
            findings.append(f"{DOCKERFILE}: expected one canonical ARG {name}")
        elif re.fullmatch(r"[0-9a-f]{64}", values[0]) is None:
            findings.append(f"{DOCKERFILE}: ARG {name} is not a 64-hex sha256")
    return findings


def check_dockerfile(text: str) -> list[str]:
    """Check the canonical release pins and Docker install blocks."""
    findings: list[str] = []
    findings.extend(
        f"{DOCKERFILE}: missing 64-hex ARG {name}"
        for name in SHA_ARGS
        if not re.search(rf"^ARG {name}=[0-9a-f]{{64}}$", text, re.MULTILINE)
    )
    findings.extend(_check_arm_docker_pins(text))
    if _unsafe_pipeline(text):
        findings.append(f"{DOCKERFILE}: curl output is piped directly to a shell/archive parser")
    if "just.systems/install.sh" in text:
        findings.append(f"{DOCKERFILE}: mutable Just installer script is forbidden")
    for tool in TOOLS:
        start = "ARG SHELLCHECK_VERSION=" if tool == "shfmt" else f"ARG {tool.upper()}_VERSION="
        block = _section(text, start, DOCKER_END[tool])
        active = _active(block)
        if (
            not block
            or DOCKER_VERIFY_MARKER[tool] not in active
            or DOCKER_DOWNLOAD_MARKER[tool] not in active
        ):
            findings.append(f"{DOCKERFILE}: {tool} must download to /tmp and verify sha256")
        if tool in ARCHIVE_TOOLS and DOCKER_ARCHIVE_MEMBER[tool] not in active:
            findings.append(f"{DOCKERFILE}: {tool} archive extraction is not file-based/exact")
    if "hadolint-Linux-" in text:
        findings.append(f"{DOCKERFILE}: hadolint asset name has stale uppercase Linux spelling")
    return findings


def check_provision(text: str) -> list[str]:
    """Check native dev-box release installers use the verified helper."""
    findings: list[str] = []
    if _unsafe_pipeline(text):
        findings.append(f"{PROVISION}: curl output is piped directly to a shell/archive parser")
    helper = _section(text, "download_verified()", "install_shellcheck()")
    if (
        TLS_FLAGS not in _active(helper)
        or "-fsSL" not in helper
        or '-o "${output}"' not in helper
        or "sha256sum -c -" not in helper
    ):
        findings.append(f"{PROVISION}: download_verified must fetch to disk and check sha256")
    for tool in TOOLS:
        block = _section(text, f"install_{tool}()", PROVISION_END[tool])
        active = _active(block)
        if "download_verified" not in block:
            findings.append(f"{PROVISION}: install_{tool} bypasses download_verified")
        if tool in ARCHIVE_TOOLS and PROVISION_ARCHIVE_MEMBER[tool] not in active:
            findings.append(f"{PROVISION}: install_{tool} lacks file-based exact extraction")
    findings.extend(
        f"{PROVISION}: canonical Docker ARG {name} is not consumed"
        for name in SHA_ARGS
        if name not in text
    )
    if "hadolint-Linux-" in text or re.search(r"as_root\s+curl", text):
        findings.append(f"{PROVISION}: stale asset spelling or privileged direct download")
    return findings


def live_findings() -> list[str]:
    """Return all findings across the two installer ownership surfaces."""
    return [
        *check_dockerfile((ROOT / DOCKERFILE).read_text(encoding="utf-8")),
        *check_provision((ROOT / PROVISION).read_text(encoding="utf-8")),
    ]


def _arm_pin_mutations(docker: str, name: str) -> tuple[tuple[str, str], ...]:
    """Return alternate Docker ARG spellings that can override an Arm pin."""
    alternate = "99.9.rel1" if name == "ARM_GCC_RELEASE" else "0" * 64
    return (
        (docker + f"\nARG {name}={alternate}\n", "duplicate"),
        (docker + f"\nARG {name}\\\n={alternate}\n", "continued"),
        (docker + f"\nARG UNUSED=ok {name}={alternate}\n", "multiple-name"),
        (docker + f"\nARG {name} {alternate}\n", "legacy"),
        (docker + f"\nARG {name}\\\n# ignored\n={alternate}\n", "comment continuation"),
        (
            docker + f"\nARG {name}\\\n  # indented ignored\n={alternate}\n",
            "indented-comment continuation",
        ),
        (docker + f"\nARG {name}\\\n\n={alternate}\n", "empty-line continuation"),
    )


def _arm_pin_noninstructions(docker: str, name: str) -> tuple[tuple[str, str], ...]:
    """Return continued non-ARG instructions that contain inert ARG-shaped text."""
    value = _docker_arg(docker, name)
    if value is None:
        return ()
    alternate = "99.9.rel1" if name == "ARM_GCC_RELEASE" else "0" * 64
    canonical = f"ARG {name}={value}\n"
    decoys = (
        (f"RUN printf decoy \\\n# ignored\nARG {name}={alternate}\n", "comment"),
        (
            f"RUN printf decoy \\\n  # indented ignored\nARG {name}={alternate}\n",
            "indented comment",
        ),
        (f"RUN printf decoy \\\n\nARG {name}={alternate}\n", "empty line"),
    )
    return tuple(
        (docker.replace(canonical, decoy + canonical, 1), label) for decoy, label in decoys
    )


def _docker_arm_selftest(docker: str) -> list[str]:
    """Return failures from malformed/missing/duplicate Arm pin cases."""
    failures: list[str] = []
    release_line = "ARG ARM_GCC_RELEASE=13.3.rel1"
    mutations = (
        (
            docker.replace(release_line, "ARG ARM_GCC_RELEASE=../../tmp", 1),
            "hostile Arm release",
        ),
        (docker + "\n  ARG ARM_GCC_RELEASE=13.3.rel1\n", "indented duplicate release"),
        (docker.replace(f"{release_line}\n", "", 1), "missing Arm release"),
    )
    for mutated, label in mutations:
        if not check_dockerfile(mutated):
            failures.append(f"Dockerfile {label} must fire")
    for name in ("ARM_GCC_RELEASE", *ARM_SHA_ARGS):
        value = _docker_arg(docker, name)
        if value is None:
            failures.append(f"canonical {name} must exist for mutation")
            continue
        for mutated, label in _arm_pin_mutations(docker, name):
            if not check_dockerfile(mutated):
                failures.append(f"Dockerfile {label} {name} must fire")
        for mutated, label in _arm_pin_noninstructions(docker, name):
            if check_dockerfile(mutated):
                failures.append(f"Dockerfile continued RUN {label} {name} must stay quiet")
    first_hash = ARM_SHA_ARGS[0]
    first_value = _docker_arg(docker, first_hash)
    if first_value and not check_dockerfile(
        docker.replace(f"ARG {first_hash}={first_value}\n", "", 1)
    ):
        failures.append(f"Dockerfile missing {first_hash} must fire")
    return failures

def _basic_selftest_failures(docker: str, provision: str) -> list[str]:
    """Exercise canonical installer inputs and direct unsafe mutations."""
    cases = (
        (bool(check_dockerfile(docker)), "canonical Dockerfile must stay quiet"),
        (bool(check_provision(provision)), "canonical native provisioner must stay quiet"),
        (
            not check_dockerfile(docker.replace(DOCKER_VERIFY_MARKER["just"], "sha256sum", 1)),
            "Dockerfile missing verification must fire",
        ),
        (
            not check_dockerfile(docker.replace("--proto-redir '=https'", "", 1)),
            "Dockerfile redirect downgrade must fire",
        ),
        (
            not check_dockerfile(docker.replace(DOCKER_ARCHIVE_MEMBER["just"], ".", 1)),
            "Dockerfile unbounded archive extraction must fire",
        ),
        (
            not check_dockerfile(docker + "\nRUN curl https://example.invalid/x | bash\n"),
            "Dockerfile curl-to-shell must fire",
        ),
        (
            not check_provision(provision.replace("download_verified", "download_unchecked", 1)),
            "native provisioner helper bypass must fire",
        ),
        (
            not check_provision(provision.replace(PROVISION_ARCHIVE_MEMBER["just"], ".", 1)),
            "native provisioner unbounded archive extraction must fire",
        ),
    )
    return [label for failed, label in cases if failed]


def selftest() -> int:
    """Prove clean live inputs stay quiet and each unsafe direction fires."""
    docker = (ROOT / DOCKERFILE).read_text(encoding="utf-8")
    provision = (ROOT / PROVISION).read_text(encoding="utf-8")
    failures = _basic_selftest_failures(docker, provision)
    failures.extend(_docker_arm_selftest(docker))
    if failures:
        print("check_download_installers.py --selftest: FAIL", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print("check_download_installers.py --selftest: PASS (Dockerfile + provisioner both-direction cases)")
    return 0



def main() -> int:
    """Run selftests or the live installer policy audit."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    findings = live_findings()
    if findings:
        print("\n".join(findings), file=sys.stderr)
        return 1
    print("check_download_installers.py: pinned download/verify/install flows are intact")
    return 0


if __name__ == "__main__":
    sys.exit(main())
