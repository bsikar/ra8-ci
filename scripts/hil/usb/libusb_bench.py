#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Measure raw bulk throughput to a CDC-ACM device, bypassing cdc_acm.

The right tool for asking "what is the device firmware actually capable of,
separate from kernel driver overhead?". ``stream_bench.py`` measures the same
link through /dev/ttyACM*, so comparing the two attributes any shortfall to
cdc_acm rather than to the firmware.

How it works:
  1. Detach the cdc_acm kernel driver from the bulk interface.
  2. Claim the data interface via libusb.
  3. Write and read bulk transfers back-to-back so the firmware never sees
     the host idle.
  4. Measure wall time for the whole round-trip.

Re-attaches cdc_acm on exit via a finally block, so the device comes back as
/dev/ttyACMx even if the benchmark fails partway -- leaving it detached would
strand the port until replug.

Requires root, since detaching a kernel driver does.

Usage on the managed bench:
  sudo /opt/ra8-hil-python/bin/python3 libusb_bench.py --vidpid 1209:000c [--bytes 1048576]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import re
import sys
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import NoReturn, Protocol
from unittest.mock import patch

CDC_DATA_INTERFACE_CLASS = 0x0A  # USB CDC data class (bInterfaceClass)
USB_TRANSFER_TYPE_BULK = 0x02  # bmAttributes transfer-type field value
USB_TRANSFER_TYPE_MASK = 0x03  # mask to extract transfer type from bmAttributes
USB_EP_DIR_IN_BIT = 0x80  # bEndpointAddress direction bit: 1 = IN
_VIDPID_RE = re.compile(r"^[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}$")
_USAGE_EXIT = 2
_SELFTEST_PAYLOAD_BYTES = 1024
_SELFTEST_URB_BYTES = 128
_SELFTEST_EP_OUT = 0x02
_SELFTEST_EP_IN = 0x82
_PUMP_DEADLINE_S = 30.0


class _EndpointLike(Protocol):
    bmAttributes: int  # noqa: N815 -- USB descriptor field
    bEndpointAddress: int  # noqa: N815 -- USB descriptor field


class _InterfaceLike(Protocol):
    bInterfaceClass: int  # noqa: N815 -- USB descriptor field
    bInterfaceNumber: int  # noqa: N815 -- USB descriptor field

    def __iter__(self) -> Iterator[_EndpointLike]: ...


class _ConfigLike(Protocol):
    bConfigurationValue: int  # noqa: N815 -- USB descriptor field

    def __iter__(self) -> Iterator[_InterfaceLike]: ...


class _UsbDeviceLike(Protocol):
    manufacturer: str | None
    product: str | None
    bus: int | None
    address: int | None

    def get_active_configuration(self) -> _ConfigLike: ...
    def is_kernel_driver_active(self, interface: int) -> bool: ...
    def detach_kernel_driver(self, interface: int) -> None: ...
    def attach_kernel_driver(self, interface: int) -> None: ...
    def write(self, endpoint: int, data: bytes, timeout: int = ...) -> int: ...
    def read(self, endpoint: int, size_or_buffer: int, timeout: int = ...) -> bytes | bytearray: ...


def _parse_vidpid(vidpid: str) -> tuple[int, int]:
    """Parse a strict 16-bit hexadecimal ``VID:PID`` pair."""
    if _VIDPID_RE.fullmatch(vidpid) is None:
        msg = f"invalid --vidpid {vidpid!r}; expected hex VID:PID (e.g. 1209:000c)"
        raise ValueError(msg)
    vid_s, pid_s = vidpid.split(":")
    return int(vid_s, 16), int(pid_s, 16)


def _driver_interfaces(intf_num: int) -> tuple[int, ...]:
    """Return non-negative comm+data interface indices to detach/re-attach."""
    return (intf_num - 1, intf_num) if intf_num > 0 else (intf_num,)


def find_bulk_endpoints(dev: _UsbDeviceLike) -> tuple[int, int, int, int] | None:
    """Locate the first interface carrying a bulk IN/OUT pair.

    Searches only CDC DATA interfaces (class 0x0A). That restriction is the
    point: CDC ACM splits the function across a comm interface and a data
    interface, and the bulk pair lives on the data one -- scanning every
    interface would match the comm interface's interrupt endpoint first.

    An interface offering only one direction is skipped rather than returned
    half-filled, since the echo bench needs both.

    Returns ``(cfg_value, interface_num, ep_out_addr, ep_in_addr)``, or None
    when the device exposes no such interface.
    """
    cfg = dev.get_active_configuration()
    for intf in cfg:
        if intf.bInterfaceClass != CDC_DATA_INTERFACE_CLASS:
            continue
        ep_out = ep_in = None
        for ep in intf:
            attr = ep.bmAttributes & USB_TRANSFER_TYPE_MASK
            if attr != USB_TRANSFER_TYPE_BULK:
                continue  # Not bulk
            if (ep.bEndpointAddress & USB_EP_DIR_IN_BIT) == 0:
                ep_out = ep.bEndpointAddress
            else:
                ep_in = ep.bEndpointAddress
        if ep_out is not None and ep_in is not None:
            return cfg.bConfigurationValue, intf.bInterfaceNumber, ep_out, ep_in
    return None


def _open_device(vidpid: str) -> tuple[_UsbDeviceLike, int, int, int]:
    """Find the device and its CDC-data bulk endpoints, or exit(2)."""
    import usb.core  # noqa: PLC0415 -- optional HIL-only dependency

    try:
        vid, pid = _parse_vidpid(vidpid)
    except ValueError as exc:
        print(f"libusb_bench: {exc}", file=sys.stderr)
        sys.exit(_USAGE_EXIT)
    dev = usb.core.find(idVendor=vid, idProduct=pid)
    if dev is None:
        print(f"No device with vid:pid {vidpid}")
        sys.exit(_USAGE_EXIT)
    print(
        f"Found {dev.manufacturer or '?'} / {dev.product or '?'} bus {dev.bus} addr {dev.address}"
    )
    info = find_bulk_endpoints(dev)
    if info is None:
        print("No CDC-data bulk endpoints found.")
        sys.exit(_USAGE_EXIT)
    cfg_val, intf_num, ep_out, ep_in = info
    print(f"cfg={cfg_val} intf={intf_num} ep_out=0x{ep_out:02x} ep_in=0x{ep_in:02x}")
    return dev, intf_num, ep_out, ep_in


def _detach_kernel_driver(dev: _UsbDeviceLike, intf_num: int) -> None:
    """Unbind cdc_acm from the comm+data interface pair so libusb can claim it."""
    import usb.core  # noqa: PLC0415 -- optional HIL-only dependency

    for i in _driver_interfaces(intf_num):
        try:
            if dev.is_kernel_driver_active(i):
                print(f"Detaching kernel driver from interface {i}")
                dev.detach_kernel_driver(i)
        except (
            NotImplementedError,
            usb.core.USBError,
        ) as e:  # short 2-iter loop; inline try is clearest
            print(f"Kernel-driver detach on intf {i} ignored: {e}")


def _pump(
    dev: _UsbDeviceLike,
    endpoints: tuple[int, int],
    payload: bytes,
    urb_size: int,
    timeout_exc: type[Exception] = TimeoutError,
) -> tuple[int, bytearray, float]:
    """Chunked write+read until both directions have moved the whole payload."""
    ep_out, ep_in = endpoints
    if urb_size <= 0:
        msg = "urb_size must be > 0"
        raise ValueError(msg)
    total_bytes = len(payload)
    sent = 0
    recv = bytearray()
    start = time.monotonic()
    deadline = start + _PUMP_DEADLINE_S
    while sent < total_bytes or len(recv) < total_bytes:
        if sent < total_bytes:
            with contextlib.suppress(timeout_exc):
                written = dev.write(ep_out, payload[sent : sent + urb_size], timeout=1000)
                if written > 0:
                    sent += written
        with contextlib.suppress(timeout_exc):
            got = dev.read(ep_in, urb_size, timeout=50)
            if got:
                recv += bytes(got)
        if time.monotonic() > deadline:
            print("TIMEOUT")
            break
    return sent, recv, time.monotonic() - start


def _report(sent: int, recv: bytes | bytearray, payload: bytes, elapsed: float) -> bool:
    """Print throughput and integrity; return True when the echo matched."""
    total_bytes = len(payload)
    oneway = total_bytes / elapsed if elapsed > 0 else 0.0
    ok = bytes(recv) == payload[: len(recv)] and len(recv) == total_bytes
    print(f"sent={sent}  recv={len(recv)}  elapsed={elapsed:.3f}s")
    print(f"one-way throughput : {oneway / 1024:9.1f} KB/s  ({oneway / 1e6 * 8:.2f} Mbps)")
    print(f"aggregate          : {2 * oneway / 1024:9.1f} KB/s  ({2 * oneway / 1e6 * 8:.2f} Mbps)")
    print(f"integrity          : {'OK' if ok else 'FAIL'}")
    if not ok:
        for i in range(min(len(recv), len(payload))):
            if recv[i] != payload[i]:
                lo, hi = max(0, i - 8), min(len(recv), i + 16)
                print(f"  first mismatch at offset {i}")
                print(f"    expected: {payload[lo:hi].hex()}")
                print(f"    received: {bytes(recv[lo:hi]).hex()}")
                break
    return ok


def bench(vidpid: str, total_bytes: int, urb_size: int) -> NoReturn:
    """Run one synchronous bulk echo benchmark over raw libusb, then exit.

    Never returns -- exits 0 when the echo matched, 1 when it did not.

    The kernel driver is re-attached in a finally block, so an exception or a
    failed run still leaves the device usable as /dev/ttyACMx; without that a
    crash here would strand the port until it was physically replugged.
    """
    import usb.core  # noqa: PLC0415 -- optional HIL-only dependency
    import usb.util  # noqa: PLC0415 -- optional HIL-only dependency

    dev, intf_num, ep_out, ep_in = _open_device(vidpid)
    try:
        _detach_kernel_driver(dev, intf_num)
        usb.util.claim_interface(dev, intf_num)
        payload = bytes((i * 131 + 17) & 0xFF for i in range(total_bytes))
        sent, recv, elapsed = _pump(
            dev, (ep_out, ep_in), payload, urb_size, timeout_exc=usb.core.USBTimeoutError
        )
        sys.exit(0 if _report(sent, recv, payload, elapsed) else 1)
    finally:
        with contextlib.suppress(Exception):
            usb.util.release_interface(dev, intf_num)
        # Re-attach the kernel driver so the device comes back as ttyACM.
        for i in _driver_interfaces(intf_num):
            with contextlib.suppress(Exception):
                dev.attach_kernel_driver(i)


@dataclass(frozen=True)
class _StubEndpoint:
    bmAttributes: int  # noqa: N815 -- USB descriptor field
    bEndpointAddress: int  # noqa: N815 -- USB descriptor field


class _StubInterface:
    def __init__(
        self, intf_class: int, intf_num: int, endpoints: tuple[_StubEndpoint, ...]
    ) -> None:
        self.bInterfaceClass = intf_class
        self.bInterfaceNumber = intf_num
        self._endpoints = endpoints

    def __iter__(self) -> Iterator[_StubEndpoint]:
        return iter(self._endpoints)


class _StubConfig:
    def __init__(self, value: int, interfaces: tuple[_StubInterface, ...]) -> None:
        self.bConfigurationValue = value
        self._interfaces = interfaces

    def __iter__(self) -> Iterator[_StubInterface]:
        return iter(self._interfaces)


class _StubDevice:
    def __init__(self, cfg: _StubConfig, *, corrupt_at: int | None = None) -> None:
        self.manufacturer = "stub"
        self.product = "cdc-echo"
        self.bus = 1
        self.address = 2
        self._cfg = cfg
        self._corrupt_at = corrupt_at
        self._buf = bytearray()
        self._seen = 0

    def get_active_configuration(self) -> _StubConfig:
        return self._cfg

    def is_kernel_driver_active(self, interface: int) -> bool:
        return interface >= 0

    def detach_kernel_driver(self, interface: int) -> None:
        _ = interface

    def attach_kernel_driver(self, interface: int) -> None:
        _ = interface

    def write(self, endpoint: int, data: bytes, timeout: int = 1000) -> int:
        _ = (endpoint, timeout)
        chunk = bytearray(data)
        if (
            self._corrupt_at is not None
            and self._seen <= self._corrupt_at < self._seen + len(chunk)
        ):
            chunk[self._corrupt_at - self._seen] ^= 0xFF
        self._seen += len(chunk)
        self._buf.extend(chunk)
        return len(data)

    def read(self, endpoint: int, size_or_buffer: int, timeout: int = 50) -> bytes:
        _ = (endpoint, timeout)
        if not self._buf:
            raise TimeoutError
        out = bytes(self._buf[:size_or_buffer])
        del self._buf[:size_or_buffer]
        return out


def _selftest_vidpid_and_endpoints() -> list[str]:
    """Verify VID:PID validation, interface bounds, and CDC-DATA endpoint selection."""
    failures: list[str] = []
    if _parse_vidpid("1209:000c") != (0x1209, 0x000C):
        failures.append("valid vid:pid 1209:000c failed to parse")
    for bad in ("1209", "1209:000c:01", "zzzz:000c", "-1:000c", "10000:000c", ""):
        try:
            _parse_vidpid(bad)
        except ValueError:
            continue
        failures.append(f"invalid vid:pid accepted: {bad!r}")

    if _driver_interfaces(0) != (0,) or _driver_interfaces(1) != (0, 1):
        failures.append("driver interface calculation allowed negative index")

    cfg = _StubConfig(
        1,
        (
            _StubInterface(0x02, 0, (_StubEndpoint(0x03, 0x81),)),
            _StubInterface(CDC_DATA_INTERFACE_CLASS, 1, (_StubEndpoint(0x02, _SELFTEST_EP_OUT),)),
            _StubInterface(
                CDC_DATA_INTERFACE_CLASS,
                2,
                (_StubEndpoint(0x02, _SELFTEST_EP_OUT), _StubEndpoint(0x02, _SELFTEST_EP_IN)),
            ),
        ),
    )
    found = find_bulk_endpoints(_StubDevice(cfg))
    if found != (1, 2, _SELFTEST_EP_OUT, _SELFTEST_EP_IN):
        failures.append(f"unexpected bulk endpoint match: {found}")
    return failures


def run_selftest() -> int:
    """Run offline libusb_bench validation, endpoint discovery, and echo selftests."""
    failures = _selftest_vidpid_and_endpoints()
    cfg = _StubConfig(
        1,
        (
            _StubInterface(
                CDC_DATA_INTERFACE_CLASS,
                1,
                (_StubEndpoint(0x02, _SELFTEST_EP_OUT), _StubEndpoint(0x02, _SELFTEST_EP_IN)),
            ),
        ),
    )
    payload = bytes((i * 131 + 17) & 0xFF for i in range(_SELFTEST_PAYLOAD_BYTES))
    with contextlib.redirect_stdout(io.StringIO()):
        sent, recv, elapsed = _pump(
            _StubDevice(cfg), (_SELFTEST_EP_OUT, _SELFTEST_EP_IN), payload, _SELFTEST_URB_BYTES
        )
        if not _report(sent, recv, payload, elapsed):
            failures.append("clean stub echo failed _report")

        sent_b, recv_b, elapsed_b = _pump(
            _StubDevice(cfg, corrupt_at=99),
            (_SELFTEST_EP_OUT, _SELFTEST_EP_IN),
            payload,
            _SELFTEST_URB_BYTES,
        )
        if _report(sent_b, recv_b, payload, elapsed_b):
            failures.append("corrupted stub echo was accepted by _report")

        class _SilentDev(_StubDevice):
            def write(self, _ep: int, _data: bytes, timeout: int = 1000) -> int:
                _ = timeout
                return 0

            def read(self, _ep: int, _size: int, timeout: int = 50) -> bytes:
                _ = timeout
                return b""

        with patch.object(sys.modules[__name__], "_PUMP_DEADLINE_S", 0.01):
            sent_t, recv_t, _ = _pump(
                _SilentDev(cfg),
                (_SELFTEST_EP_OUT, _SELFTEST_EP_IN),
                b"abcd",
                4,
            )
        if sent_t != 0 or recv_t:
            failures.append("stalled zero-write device did not stop cleanly at deadline")

    for bad_args in (
        ["--vidpid", "1209:000c", "--bytes", "0"],
        ["--vidpid", "1209:000c", "--urb", "0"],
    ):
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                main(bad_args)
            except SystemExit as exc:
                if exc.code == _USAGE_EXIT:
                    continue
        failures.append(f"invalid numeric CLI args accepted: {bad_args}")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("libusb_bench.py --selftest: ALL PASS")
    return 0


def main(argv: Sequence[str] | None = None) -> NoReturn:
    """Parse the command line and run one libusb bulk echo benchmark.

    Never returns: ``bench`` exits with the verdict (0 clean, 1 integrity
    failure, 2 device not found, invalid args, or no bulk endpoints).
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--vidpid", default=None, help="VID:PID, e.g. 1209:000c")
    ap.add_argument("--bytes", type=int, default=1048576)
    ap.add_argument("--urb", type=int, default=4096)
    ap.add_argument(
        "--selftest",
        action="store_true",
        help="Run built-in offline validation and stub echo self-tests.",
    )
    args = ap.parse_args(argv)
    if args.selftest:
        sys.exit(run_selftest())
    if not args.vidpid:
        ap.error("--vidpid is required unless --selftest is set")
    if args.bytes <= 0 or args.urb <= 0:
        print("libusb_bench: --bytes and --urb must be > 0", file=sys.stderr)
        sys.exit(_USAGE_EXIT)
    bench(args.vidpid, args.bytes, args.urb)


if __name__ == "__main__":
    main()
