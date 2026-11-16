# Standard-library unittest retains dependency-free optimized-mode controls.
# ruff: noqa: PT009, PT027
"""Independent inert boundary controls; Linux private namespaces only."""

from __future__ import annotations

import copy
import ctypes
import errno
import json
import os
import sys
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, sys.argv.pop(1))
import test_correction as fixtures
import trusted_fs
from authority_v3 import deadline, predecessor
from plan_v3 import plan
from transaction_v3 import NasAdapter, receive
from trusted_fs import Directory

FINAL_DESCRIPTOR_VALIDATION = 2


class Controls(fixtures.LinuxRuntime):
    # Build on fixture setup only; the runner below selects these new controls.
    """Keep the independent injected behavior confined to the fixture."""

    def descriptor(self, kind: str) -> None:
        """Delay final validation before a real test-owned descriptor syscall."""
        target = self.root / "independent-descriptor"
        target.mkdir(mode=0o755)
        adapter = NasAdapter()
        adapter.target = Directory(target)
        original = Directory.validate
        validations = []

        def delayed(directory: Directory) -> None:
            """Advance the fixture clock after validating the pinned directory."""
            original(directory)
            if directory.path == target:
                validations.append(True)
                if len(validations) == FINAL_DESCRIPTOR_VALIDATION:
                    self.clock[0] = 1050

        decision = {"issued": 999, "expires": 1050}
        try:
            operation = next(x for x in plan("nas-dataset")["operations"] if x["kind"] == kind)
            with (
                patch.object(Directory, "validate", delayed),
                patch.object(os, kind, wraps=getattr(os, kind)) as call,
            ):
                with self.assertRaisesRegex(ValueError, "authority"):
                    adapter.execute(
                        operation, lambda: None, lambda: deadline(decision, self.clock[0])
                    )
                call.assert_not_called()
            self.assertEqual((target.stat().st_uid, target.stat().st_mode & 0o777), (0, 0o755))
        finally:
            adapter.close()

    def test_independent_descriptor_validate_chown(self) -> None:
        """Reject descriptor validate chown in the isolated fixture."""
        self.descriptor("fchown")

    def test_independent_descriptor_validate_chmod(self) -> None:
        """Reject descriptor validate chmod in the isolated fixture."""
        self.descriptor("fchmod")

    def test_independent_missing_rename_symbol(self) -> None:
        """Reject missing rename symbol in the isolated fixture."""
        self.applied()
        with (
            self.context() as ctx,
            patch.object(trusted_fs.ctypes, "CDLL", return_value=object()),
            self.assertRaises(AttributeError),
        ):
            receive(ctx)
        pending = self.runtime / "receive" / "complete.json.pending"
        self.assertEqual(json.loads(pending.read_bytes())["status"], "RECEIVE_PREPARED")
        self.assertFalse(pending.with_name("complete.json").exists())

    def test_independent_unsupported_rename_syscall(self) -> None:
        """Reject unsupported rename syscall in the isolated fixture."""
        self.applied()
        calls = []

        class Unavailable:
            """Keep the independent injected behavior confined to the fixture."""

            def __call__(self, *args: object) -> int:
                """Model an unavailable syscall without performing a fallback."""
                calls.append(args)
                ctypes.set_errno(errno.ENOSYS)
                return -1

        class Lib:
            """Keep the independent injected behavior confined to the fixture."""

            renameat2 = Unavailable()

        with (
            self.context() as ctx,
            patch.object(trusted_fs.ctypes, "CDLL", return_value=Lib()),
            self.assertRaises(OSError) as raised,
        ):
            receive(ctx)
        self.assertEqual(raised.exception.errno, errno.ENOSYS)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][-1], 1)
        self.assertFalse((self.runtime / "receive" / "complete.json").exists())

    def test_independent_pending_fsync_failure(self) -> None:
        """Reject pending fsync failure in the isolated fixture."""
        self.applied()
        original = os.fsync

        def fail(fd: int) -> None:
            """Inject a private pending-file durability error."""
            if (self.runtime / "receive" / "complete.json.pending").exists():
                raise OSError(errno.EIO, "independent pending fsync failure")
            original(fd)

        with self.context() as ctx, patch.object(os, "fsync", fail), self.assertRaises(OSError):
            receive(ctx)
        self.assertFalse((self.runtime / "receive" / "complete.json").exists())

    def test_independent_receive_collision(self) -> None:
        """Reject receive collision in the isolated fixture."""
        self.applied()
        original = Directory.publish

        def collision(
            directory: Directory, name: str, raw: bytes, admit: Callable[[], float]
        ) -> float:
            """Create an existing fixture receipt before actual no-replace publication."""
            directory.create(name, b"collision-preserved")
            return original(directory, name, raw, admit)

        with (
            self.context() as ctx,
            patch.object(Directory, "publish", collision),
            self.assertRaises(FileExistsError),
        ):
            receive(ctx)
        self.assertEqual(
            (self.runtime / "receive" / "complete.json").read_bytes(), b"collision-preserved"
        )
        self.assertEqual(
            json.loads((self.runtime / "receive" / "complete.json.pending").read_bytes())["status"],
            "RECEIVE_PREPARED",
        )

    def test_independent_prepared_and_chronology(self) -> None:
        """Reject prepared and chronology in the isolated fixture."""
        self.applied()
        with self.context() as ctx:
            bundle = receive(ctx)
        predecessor(bundle, self.fake.value, self.seal)
        for field, value in [("admission_epoch", 1050), ("ended", 1050), ("prepared_epoch", 1001)]:
            wrong = copy.deepcopy(bundle)
            wrong["receipt"][field] = value
            with self.assertRaises(ValueError):
                predecessor(wrong, self.fake.value, self.seal)
        wrong = copy.deepcopy(bundle)
        wrong["receipt"] = json.loads((self.runtime / "receive" / "complete.json").read_bytes())
        with self.assertRaises(ValueError):
            predecessor(wrong, self.fake.value, self.seal)


if __name__ == "__main__":
    if Path("/proc/self/ns/mnt").readlink() == Path("/proc/1/ns/mnt").readlink():
        message = "private mount namespace required"
        raise RuntimeError(message)
    suite = unittest.TestSuite(
        Controls(name)
        for name in unittest.defaultTestLoader.getTestCaseNames(Controls)
        if name.startswith("test_independent_")
    )
    with patch("metadata_v3.query", side_effect=AssertionError("NAS dispatch forbidden")):
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
