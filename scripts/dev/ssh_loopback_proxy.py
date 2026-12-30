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
import ipaddress
import os
import socket
import socketserver
import subprocess
import threading
from types import SimpleNamespace
from typing import cast

DEFAULT_SSH_ALIAS = "pve"
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127


def _validate_ssh_alias(raw: str) -> str:
    """Validate an SSH host alias so it cannot inject options or whitespace."""
    value = raw.strip()
    if (
        not value
        or value.startswith("-")
        or any(
            ch.isspace() or ord(ch) < PRINTABLE_ASCII_MIN or ord(ch) == ASCII_DEL for ch in value
        )
    ):
        msg = f"invalid SSH host alias: {raw!r}"
        raise ValueError(msg)
    return value


def _load_ssh_alias(explicit: str | None = None) -> str:
    """Resolve the Proxmox SSH alias from CLI flag, env var, or default."""
    if explicit is not None:
        return _validate_ssh_alias(explicit)
    return _validate_ssh_alias(os.environ.get("RA8_PROXMOX_SSH_ALIAS", DEFAULT_SSH_ALIAS))


SSH_ALIAS = _load_ssh_alias()
LOOPBACK = "127.0.0.1"
# Linux guests take their address from their VMID inside the lab subnet.
DEFAULT_GUEST_SUBNET_PREFIX = "198.51.100."


def _load_subnet_prefix() -> str:
    raw = os.environ.get("RA8_LAB_CI_ADDRESS_PREFIX", DEFAULT_GUEST_SUBNET_PREFIX).strip()
    if not raw.endswith("."):
        msg = f"invalid RA8_LAB_CI_ADDRESS_PREFIX: {raw!r}"
        raise ValueError(msg)
    ipaddress.IPv4Address(f"{raw}0")
    return raw


def _load_windows_host(prefix: str) -> str:
    raw = os.environ.get("RA8_LAB_CI_WINDOWS_HOST", f"{prefix}31").strip()
    return str(ipaddress.IPv4Address(raw))


GUEST_SUBNET_PREFIX = _load_subnet_prefix()
WINDOWS_GUEST_HOST = _load_windows_host(GUEST_SUBNET_PREFIX)
FIXED_TARGETS = {
    "api": (LOOPBACK, "8006"),
    "guest_windows": (WINDOWS_GUEST_HOST, "22"),
}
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
            or isinstance(vmid, bool)
            or not isinstance(vmid, int)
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
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        with contextlib.suppress(OSError):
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
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        with contextlib.suppress(OSError):
            connection.shutdown(socket.SHUT_WR)


class ProxyHandler(socketserver.BaseRequestHandler):
    """Bridge one local connection to the fixed target over an SSH command channel."""

    def handle(self) -> None:
        """Run `nc` to the target on the SSH alias and pump bytes both ways."""
        target_host, target_port = self.server.target  # type: ignore[attr-defined]
        ssh_host = getattr(self.server, "ssh_host", SSH_ALIAS)
        child = subprocess.Popen(  # noqa: S603 -- fixed ssh argv, allowlisted target, no shell
            [  # noqa: S607 -- ssh from PATH, like the other lab tools
                "ssh",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "RequestTTY=no",
                ssh_host,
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
        try:
            to_child.start()
            from_child.start()
            while to_child.is_alive() and from_child.is_alive() and child.poll() is None:
                to_child.join(timeout=0.2)
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    child.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        child.wait(timeout=2.0)
            to_child.join(timeout=1.0)
            from_child.join(timeout=1.0)
            for stream in (child.stdin, child.stdout):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()


class ProxyServer(socketserver.ThreadingTCPServer):
    """Threaded loopback-only listener for one fixed target."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port: int, target: tuple[str, str], ssh_host: str | None = None) -> None:
        """Bind to the loopback port and remember the fixed target and SSH host."""
        super().__init__((LOOPBACK, port), ProxyHandler)
        self.target = target
        self.ssh_host = _load_ssh_alias(ssh_host)


def _selftest_pumping(parser: argparse.ArgumentParser) -> None:
    """Exercise bidirectional byte pumping and broken-pipe cleanup offline."""
    client_sock, proxy_sock = socket.socketpair()
    r_in, w_in = os.pipe()
    r_out, w_out = os.pipe()
    try:
        fake_child = cast(
            "subprocess.Popen[bytes]",
            SimpleNamespace(stdin=os.fdopen(w_in, "wb"), stdout=os.fdopen(r_out, "rb")),
        )
        w_in = -1
        r_out = -1
        try:
            client_sock.sendall(b"hello-proxy")
            client_sock.shutdown(socket.SHUT_WR)
            copy_socket_to_child(proxy_sock, fake_child)
            got_in = os.read(r_in, 64)
            if got_in != b"hello-proxy":
                parser.error(f"selftest socket->child mismatch: {got_in!r}")

            os.write(w_out, b"hello-client")
            os.close(w_out)
            w_out = -1
            copy_child_to_socket(proxy_sock, fake_child)
            got_out = client_sock.recv(64)
            if got_out != b"hello-client":
                parser.error(f"selftest child->socket mismatch: {got_out!r}")
        finally:
            if fake_child.stdout is not None:
                with contextlib.suppress(OSError):
                    fake_child.stdout.close()
    finally:
        for fd in (r_in, w_in, r_out, w_out):
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
        client_sock.close()
        proxy_sock.close()

    # Broken pipe on early child close must exit cleanly without raising.
    c2, p2 = socket.socketpair()
    br_in, bw_in = os.pipe()
    os.close(br_in)
    try:
        broken_child = cast(
            "subprocess.Popen[bytes]",
            SimpleNamespace(stdin=os.fdopen(bw_in, "wb"), stdout=None),
        )
        c2.sendall(b"trigger-epipe")
        c2.close()
        copy_socket_to_child(p2, broken_child)
    finally:
        p2.close()


def _selftest_vmid_sweep(parser: argparse.ArgumentParser) -> None:
    """Exhaustively check allowed, reserved, and out-of-range guest VMID mappings."""
    for vmid in range(GUEST_VMID_FIRST, GUEST_VMID_LAST + 1):
        if vmid in RESERVED_VMIDS:
            try:
                resolve_target("guest", vmid)
            except ValueError:
                continue
            parser.error(f"selftest accepted reserved guest VMID {vmid}")
        else:
            host_ip, port = resolve_target("guest", vmid)
            want_ip = f"{GUEST_SUBNET_PREFIX}{vmid - GUEST_VMID_FIRST + GUEST_HOST_OFFSET}"
            if (host_ip, port) != (want_ip, GUEST_SSH_PORT):
                parser.error(f"selftest VMID {vmid} mapped to {(host_ip, port)!r}")
    for vmid in (None, -1, 0, 8999, 9100, True, False):
        try:
            resolve_target("guest", vmid)
        except ValueError:
            continue
        parser.error(f"selftest accepted invalid guest VMID {vmid!r}")


def selftest(parser: argparse.ArgumentParser) -> None:
    """Check the VMID address mapping, fixed allowlist, and stream pumping."""
    expected = {
        9002: (f"{GUEST_SUBNET_PREFIX}12", "22"),
        9010: (f"{GUEST_SUBNET_PREFIX}20", "22"),
        9020: (f"{GUEST_SUBNET_PREFIX}30", "22"),
        9099: (f"{GUEST_SUBNET_PREFIX}109", "22"),
    }
    if any(resolve_target("guest", vmid) != address for vmid, address in expected.items()):
        parser.error("selftest failed VMID address mapping")
    _selftest_vmid_sweep(parser)
    if resolve_target("api", None) != (LOOPBACK, "8006"):
        parser.error("selftest changed API allowlist")
    if resolve_target("guest_windows", None) != (WINDOWS_GUEST_HOST, "22"):
        parser.error("selftest changed the Windows guest address")
    for fixed_target in ("api", "guest_windows"):
        try:
            resolve_target(fixed_target, 9002)
        except ValueError:
            continue
        parser.error(f"selftest accepted --vmid for fixed target {fixed_target}")
    for retired in ("guest_windows_winrm", "", "pve"):
        try:
            resolve_target(retired, None)
        except ValueError:
            continue
        parser.error(f"selftest accepted disallowed target {retired!r}")
    if _load_ssh_alias("pve-alt") != "pve-alt":
        parser.error("selftest failed explicit ssh alias resolution")
    for bad_alias in ("", "-oProxyCommand=id", "bad host"):
        try:
            _validate_ssh_alias(bad_alias)
        except ValueError:
            continue
        parser.error(f"selftest accepted unsafe SSH alias {bad_alias!r}")
    _selftest_pumping(parser)
    print("ssh_loopback_proxy.py --selftest: PASS")


def main() -> None:
    """Parse arguments, run the selftest or serve the chosen fixed target."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--port", type=int)
    parser.add_argument("--target", choices=sorted((*FIXED_TARGETS, "guest")))
    parser.add_argument("--vmid", type=int)
    parser.add_argument("--ssh-host", default=None)
    args = parser.parse_args()
    if args.selftest and args.port is None:
        args.port = SELFTEST_PORT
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
    try:
        ssh_host = _load_ssh_alias(args.ssh_host)
    except ValueError as exc:
        parser.error(str(exc))
    with ProxyServer(args.port, target, ssh_host=ssh_host) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
