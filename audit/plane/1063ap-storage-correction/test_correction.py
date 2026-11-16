# Standard-library unittest keeps the isolated fixtures dependency-free.
# ruff: noqa: PT009, PT027
"""Inert model tests on all hosts; actual descriptor/journal tests on Linux root."""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import metadata_v3 as metadata
import nas_parent_v2
import parent_transaction
import transaction_v3 as runtime
from authority_v3 import apply_gate, predecessor
from plan_v3 import DATASET, EXPORT_INPUT, HOST_UID, TARGET, TIB, capacity, plan, policy
from transaction_v3 import Context, NasAdapter, apply, expected_names, receive, verify_retained
from trusted_fs import Directory, digest, encode
from verify_package import HERE, verify


def observed(exists: bool = False, exported: bool = False) -> dict:
    """Build synthetic public metadata without consulting a live host."""
    chain = [[1, 1, "1"], [1, 2, "2"], [1, 3, "30"]]
    mounts = [
        {"source": "raid-z2", "target": "/mnt/raid-z2", "root": "/", "fstype": "zfs", "id": "30"}
    ]
    datasets = {
        "raid-z2": {
            "encryption": {"value": "off", "source": "local"},
            "guid": {"value": "123", "source": "-"},
        }
    }
    if exists:
        values = {
            "name": DATASET,
            "type": "filesystem",
            "quota": str(12 * TIB),
            "reservation": str(12 * TIB),
            "refquota": "0",
            "refreservation": "0",
            "mountpoint": TARGET,
            "mounted": "yes",
            "canmount": "on",
            "encryption": "off",
            "readonly": "off",
            "compression": "off",
            "recordsize": "1048576",
            "sync": "standard",
            "atime": "off",
            "dedup": "off",
            "acltype": "posix",
            "guid": "456",
            "aclinherit": "restricted",
            "aclmode": "discard",
        }
        datasets[DATASET] = {k: {"value": v, "source": "local"} for k, v in values.items()}
        chain.append([2, 4, "31"])
        mounts.append(
            {"source": DATASET, "target": TARGET, "root": "/", "fstype": "zfs", "id": "31"}
        )
    return {
        "host": {
            "version": "TrueNAS-25.04.0",
            "node": "inert-fixture",
            "pool_guid": "123",
            "schema_sha256": "a" * 64,
            "binaries": {},
        },
        "datasets": datasets,
        "exports": {"1": dict(id=1, **EXPORT_INPUT)} if exported else {},
        "mounts": mounts,
        "path": {
            "exists": exists,
            "chain": chain,
            "uid": HOST_UID if exists else 0,
            "gid": HOST_UID if exists else 0,
            "mode": 0o700,
        },
        "target_locked": False,
        "available": (16 if exists else 28) * TIB,
        "health": "ONLINE",
        "uid_free": True,
        "gid_free": True,
        "start": 1000,
        "end": 1000,
    }


def decisions(before: dict, seal: str = "a" * 64) -> tuple[dict, dict, dict]:
    """Create explicitly inert decisions bound to one fixture snapshot."""
    review = {
        "contract": "ra8ci-1063ap-independent-review-v4",
        "package_sha256": seal,
        "reviewer": "INERT TEST ONLY",
        "verdicts": {"nas-dataset": "ACCEPT"},
    }
    preflight = {
        "contract": "ra8ci-1063ap-preflight-v4",
        "phase": "nas-dataset",
        "snapshot": before,
        "predecessor_sha256": None,
        "nfs_impact_sha256": None,
    }
    approval = {
        "contract": "ra8ci-1063ap-apply-v4",
        "phase": "nas-dataset",
        "package_sha256": seal,
        "plan_sha256": digest(plan("nas-dataset")),
        "preflight_sha256": digest(preflight),
        "review_sha256": digest(review),
        "host_sha256": digest(before["host"]),
        "transaction_id": "1" * 32,
        "issued": 999,
        "expires": 1050,
    }
    return approval, preflight, review


class Models(unittest.TestCase):
    """Exercise storage admission and preservation using synthetic metadata."""

    def test_installed_plain_version_and_exact_json_equivalent(self) -> None:
        """Handle actual midclt string formatting without accepting release/type drift."""
        for raw in ("TrueNAS-25.04.0\n", '"TrueNAS-25.04.0"\n'):
            self.assertEqual(metadata.parse_version(raw), metadata.SUPPORTED_VERSION)
        for raw in (
            "",
            "TrueNAS-25.04.1\n",
            '"TrueNAS-25.04.1"',
            "null",
            "true",
            "2504",
            "[]",
            "{}",
            '"TrueNAS-25.04.0" trailing',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                metadata.parse_version(raw)

    def test_stable_surface_keeps_unknown_acl_encryption_and_export_fields(self) -> None:
        """Verify stable surface keeps unknown acl encryption and export fields."""
        base = {
            "pool": {"used": "1", "encryption": "off", "aclmode": "discard", "vendor:unknown": "a"}
        }
        for key in ("encryption", "aclmode", "vendor:unknown"):
            changed = copy.deepcopy(base)
            changed["pool"][key] = "changed"
            self.assertNotEqual(metadata.stable_datasets(base), metadata.stable_datasets(changed))
        changed = copy.deepcopy(base)
        changed["pool"]["used"] = "999"
        self.assertEqual(metadata.stable_datasets(base), metadata.stable_datasets(changed))
        row = {
            "id": 1,
            "path": "/other",
            "aliases": [],
            "maproot_user": None,
            "mapall_user": None,
            "vendor": {"extra": 1},
        }
        for key in row:
            changed = copy.deepcopy(row)
            changed[key] = 2 if key == "id" else "drift"
            self.assertNotEqual(metadata.stable_exports([row]), metadata.stable_exports([changed]))

    def test_overlap_alias_and_noncanonical_refusals(self) -> None:
        """Verify overlap alias and noncanonical refusals."""
        for path in ("/mnt", "/mnt/raid-z2", TARGET, TARGET + "/child"):
            for field in ("path", "aliases"):
                s = observed()
                row = {"id": 1, "path": "/unrelated", "aliases": []}
                row[field] = [path] if field == "aliases" else path
                s["exports"] = {"1": row}
                with self.subTest(path=path, field=field), self.assertRaises(ValueError):
                    metadata.preconditions(s, "nas-dataset")
        for path in ("/mnt/../mnt", "/mnt//x", "relative"):
            with self.assertRaises(ValueError):
                metadata.related(path, TARGET)

    def test_dataset_creation_and_export_preservation(self) -> None:
        """Verify dataset creation and export preservation."""
        before, after = observed(), observed(exists=True)
        metadata.created_identity(before, after)
        metadata.postconditions(before, after, "nas-dataset", after)
        exported = observed(exists=True, exported=True)
        metadata.preconditions(after, "nas-export")
        metadata.postconditions(after, exported, "nas-export")
        for mutation in ("guid", "readonly", "aclinherit", "aclmode"):
            wrong = copy.deepcopy(exported)
            wrong["datasets"][DATASET][mutation]["value"] = "999"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                metadata.postconditions(after, wrong, "nas-export")

    def test_parent_mount_alias_and_target_identity_refusals(self) -> None:
        """Verify parent mount alias and target identity refusals."""
        for mode in ("parent-fd", "target-fd", "alias", "fstype", "root"):
            s = observed(exists=True)
            if mode == "parent-fd":
                s["path"]["chain"][-2][2] = "999"
            elif mode == "target-fd":
                s["path"]["chain"][-1][2] = "999"
            elif mode == "alias":
                s["mounts"].append(dict(s["mounts"][-1], target="/elsewhere"))
            else:
                s["mounts"][-1][mode] = "wrong"
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                metadata.guard_exposure(s)

    def test_capacity_bounds_and_budgets(self) -> None:
        """Verify capacity bounds and budgets."""
        self.assertTrue(capacity(27 * TIB)["admissible"])
        self.assertFalse(capacity(27 * TIB - 1)["admissible"])
        self.assertEqual(capacity(27 * TIB)["remaining_after_reservation_bytes"], 15 * TIB)
        self.assertFalse(capacity(27 * TIB)["recovery_budget_reserved"])
        self.assertFalse(capacity(27 * TIB)["retention_guaranteed"])
        for value in (-1, True, 1.0):
            with self.assertRaises(ValueError):
                capacity(value)

    def test_policy_slash_prefix_and_reader_denies(self) -> None:
        """Verify policy slash prefix and reader denies."""
        rendered = policy()
        for row in rendered["Statement"]:
            if "Condition" in row:
                patterns = row["Condition"]["StringLike"]["s3:prefix"]
                for good in ("ra8ci-control/", "ra8ci-control/a"):
                    self.assertTrue(any(fnmatch.fnmatchcase(good, p) for p in patterns))
                for bad in ("ra8ci-control", "ra8ci-control-NEIGHBOR/key", "", "other/"):
                    self.assertFalse(any(fnmatch.fnmatchcase(bad, p) for p in patterns))
            if row["Sid"].startswith("RestoreReader"):
                self.assertFalse(
                    set(row["Action"])
                    & {"s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"}
                )

    def test_authority_binding_deadline_and_schema(self) -> None:
        """Verify authority binding deadline and schema."""
        a, p, r = decisions(observed())
        apply_gate(a, p, r, "nas-dataset", "a" * 64, 1000)
        for key in a:
            changed = copy.deepcopy(a)
            changed[key] = "wrong"
            with self.subTest(key=key), self.assertRaises((ValueError, TypeError)):
                apply_gate(changed, p, r, "nas-dataset", "a" * 64, 1000)
        for now in (998, 1050, 1061):
            with self.assertRaises(ValueError):
                apply_gate(a, p, r, "nas-dataset", "a" * 64, now)

    def test_readback_actual_acquisition_duration_age_and_future(self) -> None:
        """Verify readback actual acquisition duration age and future."""
        for start, end, now in ((1000, 1061, 1061), (1000, 1000, 1061), (1001, 1001, 1000)):
            s = observed()
            s.update(start=start, end=end)
            with self.assertRaises(ValueError):
                metadata.fresh(s, now)

    def test_both_legacy_entrypoints_refuse_before_access(self) -> None:
        """Verify both legacy entrypoints refuse before access."""
        for module in (parent_transaction, nas_parent_v2):
            for name in ("apply_phase", "apply", "receive"):
                if hasattr(module, name):
                    with self.assertRaises(ValueError):
                        getattr(module, name)(Path("/does-not-exist"), "nas-dataset")


class FakeNas:
    """Inject command outcomes and observations without dispatching host commands."""

    def __init__(self, clock: list[int]) -> None:
        """Initialize synthetic outcomes and the independently controllable clock."""
        self.clock = clock
        self.value = observed()
        self.calls = []
        self.fail = None
        self.expire = None
        self.slow = False
        self.collect_mutation = None
        self.collect_count = 0

    def collect(self, guard: Callable[[], None]) -> dict:
        """Return synthetic metadata with controllable delay and mutation injection."""
        guard()
        self.collect_count += 1
        value = copy.deepcopy(self.value)
        value.update(start=self.clock[0], end=self.clock[0])
        if self.collect_mutation:
            self.collect_mutation(value)
        if self.slow:
            self.clock[0] += 61
            value["end"] = self.clock[0]
        return value

    def pin(self, observed: dict) -> None:
        """Retain the newly created directory identity before changing ownership."""
        self.pinned = copy.deepcopy(observed["path"]["chain"])

    def execute(
        self, operation: dict, guard: Callable[[], None], admit: Callable[[], float]
    ) -> tuple[int, bytes, bytes]:
        """Dispatch only fixed operations under immediate authority validation."""
        guard()
        admit()
        index = len(self.calls)
        self.calls.append(operation)
        if self.fail == index:
            return 1, b"private output", b"private error"
        if index == 0:
            self.value = observed(exists=True)
            self.value["path"].update(uid=0, gid=0, mode=0o755)
        elif index == 1:
            self.value["path"].update(uid=HOST_UID, gid=HOST_UID)
        else:
            self.value["path"]["mode"] = 0o700
        if self.expire == index:
            self.clock[0] = 1050
        return 0, b"private output", b""

    def close(self) -> None:
        """Release only descriptors owned by this object."""


LAST_DESCRIPTOR_GUARD = 1
LINUX_ROOT = os.name == "posix" and os.geteuid() == 0 and Path("/proc/self/fdinfo").is_dir()


@unittest.skipUnless(LINUX_ROOT, "actual Linux root descriptor/journal fixture required")
class LinuxRuntime(unittest.TestCase):
    """Exercise actual Linux descriptor and journal semantics in a private tree."""

    def setUp(self) -> None:
        """Create a root-private package copy and isolated fake NAS for each test."""
        self.temp = tempfile.TemporaryDirectory(prefix="ra8ci-1063ap-", dir="/root")
        self.root = Path(self.temp.name)
        self.stage = self.root / "package"
        self.runtime = self.root / "runtime"
        self.stage.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        (self.root / "exclusion").mkdir(mode=0o700)
        for p in HERE.iterdir():
            if p.is_file():
                shutil.copyfile(p, self.stage / p.name)
                (self.stage / p.name).chmod(0o600)
        self.seal = verify(self.stage)
        self.clock = [1000]
        self.fake = FakeNas(self.clock)
        a, p, r = decisions(observed(), self.seal)
        for name, value in zip(
            ("approval.json", "preflight.json", "review.json"), (a, p, r), strict=True
        ):
            self.write(name, value)

    def tearDown(self) -> None:
        """Remove only this test-owned temporary tree after descriptors close."""
        self.temp.cleanup()

    def write(self, name: str, value: object) -> None:
        """Create private fixture inputs in the test-owned runtime directory."""
        (self.runtime / name).write_bytes(encode(value))
        (self.runtime / name).chmod(0o600)

    def context(self) -> Context:
        """Inject the fake collector and controllable clock into the real runtime."""
        return Context(self.stage, self.runtime, "nas-dataset", self.fake, lambda: self.clock[0])

    def applied(self) -> dict:
        """Build a complete inert journal and separate receive decision."""
        with self.context() as ctx:
            journal = apply(ctx)
        retained = verify_retained(journal, "nas-dataset", self.seal)
        d = {
            "contract": "ra8ci-1063ap-receive-v4",
            "phase": "nas-dataset",
            "package_sha256": self.seal,
            "host_sha256": digest(journal["before.json"]["host"]),
            "intent_sha256": digest(retained["intent"]),
            "post_sha256": digest(retained["post"]),
            "commands_sha256": digest(retained["commands"]),
            "plan_sha256": digest(plan("nas-dataset")),
            "issued": 1000,
            "expires": 1050,
        }
        self.write("receive-review.json", d)
        return journal

    def test_complete_flow_independent_receive_and_predecessor(self) -> None:
        """Verify complete flow independent receive and predecessor."""
        journal = self.applied()
        self.assertEqual(set(journal), expected_names("nas-dataset"))
        with self.context() as ctx:
            bundle = receive(ctx)
        predecessor(bundle, self.fake.value, self.seal)
        for field in bundle["receipt"]:
            wrong = copy.deepcopy(bundle)
            wrong["receipt"][field] = "wrong"
            with self.subTest(field=field), self.assertRaises((ValueError, TypeError)):
                predecessor(wrong, self.fake.value, self.seal)
        self.assertEqual(bundle["receipt"]["target_guid"], "456")
        self.assertEqual(len(self.fake.calls), 3)
        for p in (self.runtime / "transaction").iterdir():
            self.assertNotIn(b"private output", p.read_bytes())
        with self.context() as ctx, self.assertRaises(FileExistsError):
            receive(ctx)

    def test_replaced_guid_and_mount_never_received(self) -> None:
        """Verify replaced guid and mount never received."""
        self.applied()
        self.fake.value["datasets"][DATASET]["guid"]["value"] = "999"
        with self.context() as ctx, self.assertRaises(ValueError):
            receive(ctx)
        self.assertFalse((self.runtime / "receive" / "complete.json").exists())

    def test_receive_expiry_during_readback_leaves_unknown(self) -> None:
        """Verify receive expiry during readback leaves unknown."""
        self.applied()
        self.fake.slow = True
        with self.context() as ctx, self.assertRaises(ValueError):
            receive(ctx)
        self.assertFalse((self.runtime / "receive" / "complete.json").exists())
        self.assertTrue((self.runtime / "receive" / "started.json").exists())

    def test_each_partial_command_refuses_receive_and_replay(self) -> None:
        """Verify each partial command refuses receive and replay."""
        self.fake.fail = 1
        with self.context() as ctx, self.assertRaises(ValueError):
            apply(ctx)
        self.assertEqual(len(self.fake.calls), 2)
        original = {p.name: p.read_bytes() for p in (self.runtime / "transaction").iterdir()}
        self.fake.value = observed()
        with self.context() as ctx, self.assertRaises(FileExistsError):
            apply(ctx)
        self.assertEqual(
            original, {p.name: p.read_bytes() for p in (self.runtime / "transaction").iterdir()}
        )
        self.assertFalse((self.runtime / "transaction" / "postconditions.json").exists())

    def test_expiry_between_commands_stops_before_ownership(self) -> None:
        """Verify expiry between commands stops before ownership."""
        self.fake.expire = 0
        with self.context() as ctx, self.assertRaises(ValueError):
            apply(ctx)
        self.assertEqual(len(self.fake.calls), 1)
        self.assertFalse((self.runtime / "transaction" / "1-started.json").exists())

    def test_failed_create_dispatch_stops_before_ownership(self) -> None:
        """Keep a failed initial dispatch UNKNOWN without a created checkpoint."""
        self.fake.fail = 0
        with self.context() as ctx, self.assertRaises(ValueError):
            apply(ctx)
        self.assertEqual(len(self.fake.calls), 1)
        self.assertFalse((self.runtime / "transaction" / "created.json").exists())

    def test_each_descriptor_dispatch_has_one_fresh_metadata_readback(self) -> None:
        """Keep the actual dispatch guard while avoiding redundant slow NAS snapshots."""
        self.applied()
        expected = 5  # before, created, fchown guard, fchmod guard, after
        self.assertEqual(self.fake.collect_count, expected)

    def test_failed_final_descriptor_operation_cannot_publish_postconditions(self) -> None:
        """Retain all transitions while refusing receipt after the last command fails."""
        self.fake.fail = 2
        with self.context() as ctx, self.assertRaises(ValueError):
            apply(ctx)
        self.assertEqual(len(self.fake.calls), len(plan("nas-dataset")["operations"]))
        self.assertFalse((self.runtime / "transaction" / "postconditions.json").exists())

    def test_real_descriptor_ownership_and_mode_on_fixture_only(self) -> None:
        """Exercise the adapter's actual fchown/fchmod on a test-owned directory."""
        target = self.root / "ownership-fixture"
        target.mkdir(mode=0o700)
        adapter = NasAdapter()
        adapter.target = Directory(target)
        checked = []
        try:
            for operation in plan("nas-dataset")["operations"][1:]:
                rc, _stdout, _stderr = adapter.execute(
                    operation, lambda: checked.append(True), lambda: self.clock[0]
                )
                self.assertEqual(rc, 0)
            st = target.stat()
            self.assertEqual(
                (st.st_uid, st.st_gid, st.st_mode & 0o777), (HOST_UID, HOST_UID, 0o700)
            )
            self.assertTrue(checked)
        finally:
            adapter.close()

    def test_real_bind_mount_replacement_changes_pinned_mount_identity(self) -> None:
        """Reject a replacement bind mount inside a private Linux mount namespace."""
        own = Path("/proc/self/ns/mnt").readlink()
        if own == Path("/proc/1/ns/mnt").readlink():
            self.skipTest("requires an independently isolated mount namespace")
        source, target = self.root / "mount-source", self.root / "mount-target"
        source.mkdir(mode=0o700)
        target.mkdir(mode=0o700)
        with Directory(target) as pinned:
            subprocess.run(  # noqa: S603 -- fixed utility and two test-owned paths in private namespace
                ["/usr/bin/mount", "--bind", str(source), str(target)],
                check=True,
                capture_output=True,
                timeout=10,
            )
            try:
                with self.assertRaises(ValueError):
                    pinned.validate()
            finally:
                subprocess.run(  # noqa: S603 -- unmount only this fixture bind in private namespace
                    ["/usr/bin/umount", str(target)],
                    check=True,
                    capture_output=True,
                    timeout=10,
                )

    def test_actual_ancestry_symlink_permissions_and_replacement(self) -> None:
        """Verify actual ancestry symlink permissions and replacement."""
        directory = self.root / "pin"
        directory.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(directory, target_is_directory=True)
        with self.assertRaises(OSError):
            Directory(link)
        with Directory(directory) as pinned:
            directory.rename(self.root / "old")
            directory.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                pinned.validate()
        directory.chmod(0o777)
        with self.assertRaises(ValueError):
            Directory(directory)

    def test_actual_exclusive_creation_hardlink_and_fsync_order(self) -> None:
        """Verify actual exclusive creation hardlink and fsync order."""
        with Directory(self.runtime, private=True) as directory:
            events = []
            original_open, original_fsync = os.open, os.fsync

            def opened(*args: object, **kwargs: object) -> int:
                """Validate this local fixture boundary without contacting a live service."""
                fd = original_open(*args, **kwargs)
                if args[0] == "new.json":
                    events.append(("open", fd))
                return fd

            def synced(fd: int) -> None:
                """Validate this local fixture boundary without contacting a live service."""
                events.append(("fsync", fd))
                original_fsync(fd)

            with (
                patch("trusted_fs.os.open", side_effect=opened),
                patch("trusted_fs.os.fsync", side_effect=synced),
            ):
                directory.create("new.json", b"{}\n")
            self.assertEqual(events[0][0], "open")
            self.assertEqual(events[-1], ("fsync", directory.fd))
            self.assertGreaterEqual(sum(e[0] == "fsync" for e in events), 2)
            with self.assertRaises(FileExistsError):
                directory.create("new.json", b"changed")
            os.link(self.runtime / "new.json", self.runtime / "hardlink.json")
            with self.assertRaises(ValueError):
                directory.read("hardlink.json")

    def test_changed_package_and_changed_decision_before_dispatch(self) -> None:
        """Verify changed package and changed decision before dispatch."""
        with self.context() as ctx:
            ctx.load(["approval.json"])
            self.write("approval.json", {"changed": True})
            with self.assertRaises(ValueError):
                ctx.base_guard()
        (self.stage / "plan_v3.py").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.context()

    def test_distinct_runtime_directories_cannot_hold_the_same_resource_lock(self) -> None:
        """Reject concurrent attempts even when each has a fresh runtime directory."""
        other = self.root / "other-runtime"
        other.mkdir(mode=0o700)
        with self.context(), self.assertRaises(BlockingIOError):
            Context(self.stage, other, "nas-dataset", self.fake, lambda: self.clock[0])

    def _expire_at_last_descriptor_guard(self, kind: str) -> None:
        """Reproduce the independent review delay before a real fixture syscall."""
        target = self.root / "late-descriptor-fixture"
        target.mkdir(mode=0o755)
        real = NasAdapter()
        original = self.fake.execute

        def pin(_observed: dict) -> None:
            """Inject only a test-owned pinned directory into the real adapter."""
            real.target = Directory(target)

        def execute(
            operation: dict, guard: Callable[[], None], admit: Callable[[], float]
        ) -> tuple[int, bytes, bytes]:
            """Delay only the last full guard for the selected descriptor operation."""
            if operation["kind"] == "command":
                return original(operation, guard, admit)
            calls = [0]

            def delayed_guard() -> None:
                """Advance the clock after the original final lineage guard passes."""
                guard()
                calls[0] += 1
                if operation["kind"] == kind and calls[0] == LAST_DESCRIPTOR_GUARD:
                    self.clock[0] = 1050

            self.fake.calls.append(operation)
            result = real.execute(operation, delayed_guard, admit)
            if operation["kind"] == "fchown":
                self.fake.value["path"].update(uid=HOST_UID, gid=HOST_UID)
            else:
                self.fake.value["path"]["mode"] = 0o700
            return result

        self.fake.pin = pin
        self.fake.execute = execute
        try:
            with (
                self.context() as ctx,
                patch.object(runtime.os, kind, wraps=getattr(os, kind)) as syscall,
                self.assertRaises(ValueError),
            ):
                apply(ctx)
            syscall.assert_not_called()
            expected_uid = 0 if kind == "fchown" else HOST_UID
            self.assertEqual(target.stat().st_uid, expected_uid)
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        finally:
            real.close()

    def test_expiry_after_final_lineage_refuses_real_fchown(self) -> None:
        """Block the review's expired ownership syscall before it can execute."""
        self._expire_at_last_descriptor_guard("fchown")

    def test_expiry_after_final_lineage_refuses_real_fchmod(self) -> None:
        """Block the review's expired permission syscall before it can execute."""
        self._expire_at_last_descriptor_guard("fchmod")

    def test_expiry_in_receipt_ancestry_validation_never_publishes(self) -> None:
        """Leave only pending evidence when receipt validation consumes authority."""
        self.applied()
        original = Directory.validate
        pending = self.runtime / "receive" / "complete.json.pending"

        def delayed(directory: Directory) -> None:
            """Delay the actual receipt directory after its prepared file exists."""
            original(directory)
            if directory.path == pending.parent and pending.exists():
                self.clock[0] = 1050

        with (
            self.context() as ctx,
            patch.object(Directory, "validate", delayed),
            self.assertRaises(ValueError),
        ):
            receive(ctx)
        self.assertTrue(pending.exists())
        self.assertFalse((pending.parent / "complete.json").exists())

    def _receipt_fsync_control(self, when: str, fail: bool = False) -> None:
        """Inject expiry or an I/O error at a real receipt file/directory sync."""
        self.applied()
        original = os.fsync
        pending = self.runtime / "receive" / "complete.json.pending"
        complete = pending.parent / "complete.json"

        def synced(fd: int) -> None:
            """Preserve actual fsync except at the named injected failure boundary."""
            selected = complete.exists() if when == "published" else pending.exists()
            if selected and fail:
                message = "inert receipt directory fsync failure"
                raise OSError(message)
            original(fd)
            if selected:
                self.clock[0] = 1050

        expected = OSError if fail else ValueError
        with self.context() as ctx, patch.object(os, "fsync", synced), self.assertRaises(expected):
            receive(ctx)
        if complete.exists():
            self.assertEqual(json.loads(complete.read_bytes())["status"], "RECEIVE_PREPARED")
        else:
            self.assertTrue(pending.exists())

    def test_expiry_during_pending_fsync_never_publishes(self) -> None:
        """Do not rename a prepared receipt after authority is consumed by its sync."""
        self._receipt_fsync_control("pending")

    def test_expiry_during_publication_fsync_never_returns_acceptance(self) -> None:
        """Published prepared evidence is not acceptance after a slow directory sync."""
        self._receipt_fsync_control("published")

    def test_receipt_directory_fsync_failure_never_returns_acceptance(self) -> None:
        """Keep a failed durability attempt UNKNOWN even if prepared JSON is visible."""
        self._receipt_fsync_control("published", fail=True)

    def test_atomic_publication_cannot_replace_existing_receipt(self) -> None:
        """Exercise actual RENAME_NOREPLACE against a fixture-owned existing file."""
        with Directory(self.runtime, private=True) as directory:
            directory.create("existing.json", b"original")
            with self.assertRaises(FileExistsError):
                directory.publish("existing.json", b"replacement", lambda: self.clock[0])
            self.assertEqual(directory.read("existing.json"), b"original")
            self.assertEqual(directory.read("existing.json.pending"), b"replacement")

    def test_prepared_file_cannot_replace_accepted_bundle_and_clocks_are_distinct(self) -> None:
        """Bind preparation, atomic admission and durable completion independently."""
        self.applied()
        original = os.fsync
        pending = self.runtime / "receive" / "complete.json.pending"
        complete = pending.parent / "complete.json"

        def synced(fd: int) -> None:
            """Advance time at actual file preparation and directory publication syncs."""
            original(fd)
            if complete.exists():
                self.clock[0] = 1003
            elif pending.exists():
                self.clock[0] = 1002

        with self.context() as ctx, patch.object(os, "fsync", synced):
            bundle = receive(ctx)
        receipt = bundle["receipt"]
        self.assertEqual(
            (receipt["prepared_epoch"], receipt["admission_epoch"], receipt["ended"]),
            (1000, 1002, 1003),
        )
        predecessor(bundle, self.fake.value, self.seal)
        wrong = copy.deepcopy(bundle)
        wrong["receipt"] = json.loads(complete.read_bytes())
        with self.assertRaises(ValueError):
            predecessor(wrong, self.fake.value, self.seal)

    def test_missing_extra_and_failed_command_records_rejected(self) -> None:
        """Verify missing extra and failed command records rejected."""
        journal = self.applied()
        mutations = []
        missing = copy.deepcopy(journal)
        del missing["1-returned.json"]
        mutations.append(missing)
        extra = copy.deepcopy(journal)
        extra["3-returned.json"] = {}
        mutations.append(extra)
        wrong = copy.deepcopy(journal)
        wrong["1-returned.json"]["rc"] = 1
        mutations.append(wrong)
        wrong = copy.deepcopy(journal)
        wrong["1-returned.json"]["started_sha256"] = "0" * 64
        mutations.append(wrong)
        for value in mutations:
            with self.assertRaises(ValueError):
                verify_retained(value, "nas-dataset", self.seal)


if __name__ == "__main__":
    with patch(
        "metadata_v3.query", side_effect=AssertionError("NAS dispatch disabled in fixtures")
    ):
        unittest.main(verbosity=2)
