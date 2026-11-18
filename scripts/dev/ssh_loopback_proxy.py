#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Expose one fixed remote loopback target through ordinary SSH stdio.

The Proxmox SSH service disables TCP forwarding. This small local proxy keeps
that policy intact: each localhost connection gets an SSH command channel to
the exact approved `nc` target, with no user-controlled remote command or
remote address.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import socket
import socketserver
import subprocess
import threading

SSH_ALIAS = "pve"
LOOPBACK = "127.0.0.1"
FIXED_TARGETS = {
    "api": (LOOPBACK, "8006"),
    "guest_windows": ("10.250.19.31", "22"),
}

# Linux guests take their address from their VMID inside the lab subnet.
GUEST_SUBNET_PREFIX = "10.250.19."
GUEST_VMID_FIRST = 9000
GUEST_VMID_LAST = 9099
GUEST_HOST_OFFSET = 10
RESERVED_VMIDS = (9000, 9001, 9011, 9012, 9021)
GUEST_SSH_PORT = "22"

UNPRIVILEGED_PORT_FIRST = 1024
PORT_LAST = 65535
SELFTEST_PORT = 12345
CHUNK_BYTES = 65536

INVALID_GUEST = "Linux guest target requires a non-template VMID from 9000 to 9099"
VMID_ONLY_FOR_GUEST = "--vmid is supported only with --target guest"
NOT_ALLOWLISTED = "target is not allowlisted"


def resolve_target(target: str, vmid: int | None) -> tuple[str, str]:
    """Resolve only fixed allowlisted endpoints or a reserved Linux guest VMID."""
    if target == "guest":
        if (
            vmid is None
            or not GUEST_VMID_FIRST <= vmid <= GUEST_VMID_LAST
            or vmid in RESERVED_VMIDS
        ):
            raise ValueError(INVALID_GUEST)
        host = vmid - GUEST_VMID_FIRST + GUEST_HOST_OFFSET
        return (f"{GUEST_SUBNET_PREFIX}{host}", GUEST_SSH_PORT)
    if vmid is not None:
        raise ValueError(VMID_ONLY_FOR_GUEST)
    try:
        return FIXED_TARGETS[target]
    except KeyError as exc:
        raise ValueError(NOT_ALLOWLISTED) from exc


def copy_socket_to_child(connection: socket.socket, child: subprocess.Popen[bytes]) -> None:
    """Copy bytes from the local client into the SSH child until either side closes."""
    stdin = child.stdin
    if stdin is None:
        return
    try:
        while True:
            chunk = connection.recv(CHUNK_BYTES)
            if not chunk:
                break
            stdin.write(chunk)
            stdin.flush()
    finally:
        stdin.close()


def copy_child_to_socket(connection: socket.socket, child: subprocess.Popen[bytes]) -> None:
    """Copy bytes from the SSH child back to the local client, then half-close it."""
    try:
        stdout = child.stdout
        if stdout is None:
            return
        while True:
            chunk = os.read(stdout.fileno(), CHUNK_BYTES)
            if not chunk:
                break
            connection.sendall(chunk)
    finally:
        with contextlib.suppress(OSError):
            connection.shutdown(socket.SHUT_WR)


class ProxyHandler(socketserver.BaseRequestHandler):
    """Bridge one local connection to the fixed target over an SSH command channel."""

    def handle(self) -> None:
        """Run `nc` to the target on the SSH alias and pump bytes both ways."""
        target_host, target_port = self.server.target  # type: ignore[attr-defined]
        child = subprocess.Popen(  # noqa: S603 -- fixed ssh argv, allowlisted target, no shell
            [  # noqa: S607 -- ssh from PATH, like the other lab tools
                "ssh",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "RequestTTY=no",
                SSH_ALIAS,
                "/usr/bin/nc",
                target_host,
                target_port,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        to_child = threading.Thread(
            target=copy_socket_to_child, args=(self.request, child), daemon=True
        )
        from_child = threading.Thread(
            target=copy_child_to_socket, args=(self.request, child), daemon=True
        )
        to_child.start()
        from_child.start()
        while to_child.is_alive() and from_child.is_alive() and child.poll() is None:
            to_child.join(timeout=0.2)
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                child.kill()
        to_child.join(timeout=1.0)
        from_child.join(timeout=1.0)


class ProxyServer(socketserver.ThreadingTCPServer):
    """Threaded loopback-only listener for one fixed target."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int, target: tuple[str, str]) -> None:
        """Bind to the loopback port and remember the fixed target."""
        super().__init__((LOOPBACK, port), ProxyHandler)
        self.target = target


def selftest(parser: argparse.ArgumentParser) -> None:
    """Check the VMID address mapping and the fixed allowlist, then report PASS."""
    expected = {
        9002: ("10.250.19.12", "22"),
        9010: ("10.250.19.20", "22"),
        9020: ("10.250.19.30", "22"),
        9099: ("10.250.19.109", "22"),
    }
    if any(resolve_target("guest", vmid) != address for vmid, address in expected.items()):
        parser.error("selftest failed VMID address mapping")
    for vmid in (None, 9000, 9001, 9011, 9012, 9021, 9100):
        try:
            resolve_target("guest", vmid)
        except ValueError:
            continue
        parser.error(f"selftest accepted invalid guest VMID {vmid}")
    if resolve_target("api", None) != (LOOPBACK, "8006"):
        parser.error("selftest changed API allowlist")
    if resolve_target("guest_windows", None) != ("10.250.19.31", "22"):
        parser.error("selftest changed the Windows guest address")
    for retired in ("guest_windows_winrm",):
        try:
            resolve_target(retired, None)
        except ValueError:
            continue
        parser.error(f"selftest accepted retired target {retired}")
    print("ssh_loopback_proxy.py --selftest: PASS")


def main() -> None:
    """Parse arguments, run the selftest or serve the chosen fixed target."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--port", type=int)
    parser.add_argument("--target", choices=sorted((*FIXED_TARGETS, "guest")))
    parser.add_argument("--vmid", type=int)
    args = parser.parse_args()
    if args.selftest:
        args.port = args.port or SELFTEST_PORT
    if args.port is None or not UNPRIVILEGED_PORT_FIRST <= args.port <= PORT_LAST:
        parser.error("--port must be an unprivileged local port")
    if args.selftest:
        selftest(parser)
        return
    if args.target is None:
        parser.error("--target is required")
    try:
        target = resolve_target(args.target, args.vmid)
    except ValueError as exc:
        parser.error(str(exc))
    with ProxyServer(args.port, target) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
