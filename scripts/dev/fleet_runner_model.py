# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Host-class naming and transport derivations for the fleet model."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class HostClass:
    """Describe the transport and role of one host class.

    Attributes:
        transport: Remote transport; only ``ssh`` remains.
        summary: One-line human-readable description.
    """

    transport: str
    summary: str


CLASSES: dict[str, HostClass] = {
    "k8s_node": HostClass(
        transport="ssh",
        summary="the single-node k3s cluster that hosts the vault",
    ),
    "dev_box": HostClass(
        # The repo-scoped HIL listener is declared by the host's hil_runner
        # block; it is the only runner the fleet still carries.
        transport="ssh",
        summary="the shared verification box and dedicated HIL listener",
    ),
    "hil_bench": HostClass(
        transport="ssh",
        summary="the hardware-in-the-loop bench",
    ),
}


def validate_classes() -> list[str]:
    """Verify declared host classes use supported transports and non-empty summaries."""
    problems: list[str] = []
    for name, spec in CLASSES.items():
        if not name.strip():
            problems.append("CLASSES contains a blank host-class key")
        if spec.transport != "ssh":
            problems.append(f"CLASSES[{name!r}] uses unsupported transport {spec.transport!r}")
        if not spec.summary.strip():
            problems.append(f"CLASSES[{name!r}] carries an empty summary")
    return problems


def remote_shell(host: dict[str, Any]) -> str:
    """Return the fixed remote command that executes a stdin shell script."""
    host_class = host.get("class")
    if not isinstance(host_class, str) or host_class not in CLASSES:
        message = f"unknown fleet host class: {host_class!r}"
        raise ValueError(message)
    transport = CLASSES[host_class].transport
    if transport != "ssh":
        message = f"unsupported fleet transport: {transport}"
        raise ValueError(message)
    return "/bin/bash -s"


def _selftest() -> list[str]:
    """Verify host-class invariants and remote_shell() error handling."""
    failures = list(validate_classes())
    failures.extend(
        f"remote_shell() drifted for class {name!r}"
        for name in CLASSES
        if remote_shell({"class": name}) != "/bin/bash -s"
    )
    for bad_host, label in (
        ({}, "missing class"),
        ({"class": None}, "None class"),
        ({"class": 123}, "non-string class"),
        ({"class": "unknown_box"}, "unknown class"),
    ):
        try:
            remote_shell(bad_host)
        except ValueError:
            pass
        else:
            failures.append(f"remote_shell() accepted {label}")

    saved = CLASSES.copy()
    try:
        CLASSES["bad_proto"] = HostClass(transport="telnet", summary="bad")
        if not any("unsupported transport" in p for p in validate_classes()):
            failures.append("validate_classes() missed unsupported transport")
        try:
            remote_shell({"class": "bad_proto"})
        except ValueError:
            pass
        else:
            failures.append("remote_shell() accepted non-ssh transport")
    finally:
        CLASSES.clear()
        CLASSES.update(saved)
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run fleet host-class and remote-shell self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"fleet_runner_model: {failure}", file=sys.stderr)
        return 1
    print("fleet_runner_model.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
