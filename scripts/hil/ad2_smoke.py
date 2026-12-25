#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Smoke-test the Digilent Analog Discovery 2 through the WaveForms SDK.

Answers one question: can this bench actually capture with the AD2? That needs
three separate things to be true, and this script fails distinctly on each so
the failure names its own fix:

1. ``libdwf`` loads. The WaveForms deb is installed by extracting it, not by
   apt (see the ``ad2_tools`` Ansible role for why), so a botched extract shows
   up here as a load error rather than as a missing package.
2. The SDK enumerates at least one device. Distinguishes "instrument unplugged
   or claimed by ``ftdi_sio``" from "software broken".
3. A device opens. This is the step that needs
   ``/usr/share/digilent/waveforms`` -- without those firmware/configuration
   resources ``FDwfDeviceOpen`` fails with "Device not supported. No compatible
   configuration found", which enumeration alone would never reveal.

A device that is already open in another process reports "busy", which counts
as a PASS: it proves the library, the device and the resources are all good,
and a bench running a live capture must not be flagged as broken.

Exit status is 0 on pass and 1 on any failure, so it is usable as a gate.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import io
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

# libdwf reports failure as 0 and success as non-zero (its own convention, not
# an errno), and hands back a device handle of 0 for "not opened".
DWF_FAILURE = 0
DWF_BAD_HANDLE = 0
# FDwfEnum device filter: 0 == enumfilterAll, every supported Digilent device.
DWF_ENUM_FILTER_ALL = 0
# FDwfGetLastErrorMsg writes into a caller-supplied buffer; the SDK documents
# 512 bytes as the required size.
DWF_ERROR_BUFFER_BYTES = 512
# Substring libdwf puts in the error message when the device is healthy but
# already claimed by another process. Matched case-insensitively.
DWF_BUSY_MARKER = "busy"


def load_dwf() -> ctypes.CDLL | None:
    """Load the WaveForms shared library.

    Returns:
        The loaded ``libdwf`` handle, or None when it cannot be loaded. The
        loader's own message and the remedy are printed to stderr in that case.
    """
    try:
        return ctypes.CDLL("libdwf.so")
    except OSError as exc:
        print(
            f"FAIL: cannot load libdwf.so: {exc}\n"
            "      The WaveForms SDK is not installed, or /usr/local/lib is not\n"
            "      in the loader cache. Re-run the ad2_tools Ansible role.",
            file=sys.stderr,
        )
        return None


def last_error(dwf: ctypes.CDLL) -> str:
    """Read the most recent libdwf error message.

    Args:
        dwf: The loaded ``libdwf`` handle.

    Returns:
        The SDK's error text, or a placeholder when it reported none.
    """
    buf = ctypes.create_string_buffer(DWF_ERROR_BUFFER_BYTES)
    dwf.FDwfGetLastErrorMsg(buf)
    return buf.value.decode(errors="replace").strip() or "(no message)"


def sdk_version(dwf: ctypes.CDLL) -> str:
    """Query the WaveForms SDK version string.

    Args:
        dwf: The loaded ``libdwf`` handle.

    Returns:
        The version reported by ``FDwfGetVersion``.
    """
    buf = ctypes.create_string_buffer(DWF_ERROR_BUFFER_BYTES)
    dwf.FDwfGetVersion(buf)
    return buf.value.decode(errors="replace").strip()


def enum_devices(dwf: ctypes.CDLL) -> int | None:
    """Count the Digilent devices the SDK can see.

    Args:
        dwf: The loaded ``libdwf`` handle.

    Returns:
        The number of enumerated devices, or None when the enumeration call
        itself failed (as opposed to succeeding with a count of zero).
    """
    count = ctypes.c_int()
    if dwf.FDwfEnum(ctypes.c_int(DWF_ENUM_FILTER_ALL), ctypes.byref(count)) == DWF_FAILURE:
        return None
    return None if count.value < 0 else count.value


def try_open(dwf: ctypes.CDLL) -> tuple[bool, str]:
    """Attempt to open the first available device and close it again.

    Args:
        dwf: The loaded ``libdwf`` handle.

    Returns:
        A ``(ok, detail)`` pair. ``ok`` is True when the device opened, or when
        it refused because another process holds it -- both prove the SDK, the
        device and the configuration resources are sound. ``detail`` is a
        human-readable outcome.
    """
    handle = ctypes.c_int()
    opened = dwf.FDwfDeviceOpen(ctypes.c_int(-1), ctypes.byref(handle))
    if opened != DWF_FAILURE and handle.value != DWF_BAD_HANDLE:
        dwf.FDwfDeviceClose(handle)
        return True, "opened and closed cleanly"

    detail = last_error(dwf)
    if DWF_BUSY_MARKER in detail.lower():
        return True, f"busy -- another process holds it ({detail})"
    return False, detail


@dataclass
class _FakeDwf:
    """Minimal ctypes-compatible libdwf stub for deterministic offline selftests."""

    _version: bytes = b"3.22.2"
    _enum_ok: int = 1
    _device_count: int = 1
    _open_ok: int = 1
    _open_handle: int = 7
    _error_msg: bytes = b""
    closed_handles: list[int] = field(default_factory=list)

    def FDwfGetVersion(self, buf: ctypes.Array[ctypes.c_char]) -> int:  # noqa: N802
        """Populate version buffer."""
        buf.value = self._version
        return 1

    def FDwfGetLastErrorMsg(self, buf: ctypes.Array[ctypes.c_char]) -> int:  # noqa: N802
        """Populate last error message buffer."""
        buf.value = self._error_msg
        return 1

    def FDwfEnum(self, _filter_val: ctypes.c_int, count_ref: object) -> int:  # noqa: N802
        """Populate enumerated device count."""
        ctypes.cast(count_ref, ctypes.POINTER(ctypes.c_int)).contents.value = self._device_count
        return self._enum_ok

    def FDwfDeviceOpen(self, _idx: ctypes.c_int, handle_ref: object) -> int:  # noqa: N802
        """Populate device handle on open."""
        ctypes.cast(handle_ref, ctypes.POINTER(ctypes.c_int)).contents.value = self._open_handle
        return self._open_ok

    def FDwfDeviceClose(self, handle: ctypes.c_int) -> int:  # noqa: N802
        """Record closed device handle."""
        self.closed_handles.append(handle.value)
        return 1


def run_selftest() -> int:
    """Verify all pass/fail/busy branches of ad2_smoke without hardware."""
    failures: list[str] = []

    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        if main([], dwf_loader=lambda: None) != 1:
            failures.append("missing libdwf did not return 1")

        if main([], dwf_loader=lambda: _FakeDwf(_enum_ok=0, _error_msg=b"usb err")) != 1:
            failures.append("FDwfEnum failure did not return 1")

        if main([], dwf_loader=lambda: _FakeDwf(_device_count=0)) != 1:
            failures.append("zero devices did not return 1")

        neg_err = io.StringIO()
        with contextlib.redirect_stderr(neg_err):
            neg_rc = main([], dwf_loader=lambda: _FakeDwf(_device_count=-1, _error_msg=b"bad cnt"))
        if neg_rc != 1 or "FDwfEnum failed" not in neg_err.getvalue():
            failures.append("negative device count was not treated as FDwfEnum failure")

        broken_err = io.StringIO()
        with contextlib.redirect_stderr(broken_err):
            broken_rc = main([], dwf_loader=object)  # type: ignore[arg-type]
        if broken_rc != 1 or "libdwf call error" not in broken_err.getvalue():
            failures.append("missing libdwf symbol did not return 1 cleanly")

        if (
            main(
                [],
                dwf_loader=lambda: _FakeDwf(
                    _open_ok=0,
                    _open_handle=0,
                    _error_msg=b"No compatible configuration found",
                ),
            )
            != 1
        ):
            failures.append("non-busy FDwfDeviceOpen failure did not return 1")

        if (
            main(
                [],
                dwf_loader=lambda: _FakeDwf(
                    _open_ok=0,
                    _open_handle=0,
                    _error_msg=b"Device is BUSY in another process",
                ),
            )
            != 0
        ):
            failures.append("busy device did not return 0")

        happy = _FakeDwf(_open_ok=1, _open_handle=42)
        if main([], dwf_loader=lambda: happy) != 0:
            failures.append("healthy open/close did not return 0")
        if happy.closed_handles != [42]:
            failures.append(f"expected closed handle [42], got {happy.closed_handles}")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print("ad2_smoke.py --selftest: ALL PASS")
    return 0


def main(
    argv: Sequence[str] | None = None,
    dwf_loader: Callable[[], ctypes.CDLL | None] = load_dwf,
) -> int:
    """Run the three-stage smoke test or built-in offline selftest.

    Returns:
        0 when the bench can capture, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description="Smoke-test Analog Discovery 2 via libdwf.")
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run built-in offline self-tests using a stub libdwf.",
    )
    args = parser.parse_args(argv)
    if args.selftest:
        return run_selftest()

    dwf = dwf_loader()
    if dwf is None:
        return 1
    try:
        return _run_probe(dwf)
    except (AttributeError, OSError, ctypes.ArgumentError) as exc:
        print(f"FAIL: libdwf call error: {exc}", file=sys.stderr)
        return 1


def _run_probe(dwf: ctypes.CDLL) -> int:
    """Execute the version, enumeration, and open checks against a loaded SDK."""
    print(f"libdwf loaded, SDK version {sdk_version(dwf)}")

    count = enum_devices(dwf)
    if count is None:
        print(f"FAIL: FDwfEnum failed: {last_error(dwf)}", file=sys.stderr)
        return 1
    if count < 1:
        print(
            "FAIL: libdwf enumerates no devices.\n"
            "      Check the AD2 is plugged in and powered (lsusb -d 0403:6014),\n"
            "      and that the Adept runtime's udev rules ran dftdrvdtch to\n"
            "      detach ftdi_sio from the interface.",
            file=sys.stderr,
        )
        return 1
    print(f"libdwf enumerates {count} device(s)")

    ok, detail = try_open(dwf)
    if not ok:
        print(
            f"FAIL: FDwfDeviceOpen failed: {detail}\n"
            "      'No compatible configuration found' means the device\n"
            "      firmware/configuration resources are missing -- they must be\n"
            "      installed to /usr/share/digilent/waveforms. Re-run the\n"
            "      ad2_tools Ansible role.",
            file=sys.stderr,
        )
        return 1

    print(f"device open: {detail}")
    print("PASS: the AD2 is present and capture-capable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
