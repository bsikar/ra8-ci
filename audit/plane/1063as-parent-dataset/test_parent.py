# Standard-library unittest keeps root fixtures independent of extra packages.
# ruff: noqa: PT009, PT027
"""Parent-wrapper protocol and real private-file flow using an inert NAS adapter."""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bootstrap  # noqa: E402 -- explicit fixture path under python -I
import parent_dataset as parent  # noqa: E402 -- explicit fixture path under python -I

PLANE = HERE.parent
NAMESPACE = "1" * 32
SOURCE = (HERE / "parent_dataset.py").read_bytes()


def payload(root: Path) -> dict[str, str]:
    """Encode exact public artifact bytes without newline conversion."""
    return {
        p.name: base64.b64encode(p.read_bytes()).decode() for p in root.iterdir() if p.is_file()
    }


def fixture_module() -> types.ModuleType:
    """Load the accepted fixture helper without running its command-line tests."""
    root = PLANE / "1063ap-storage-correction"
    sys.path.insert(0, str(root))
    spec = importlib.util.spec_from_file_location(
        "parent_accepted_fixtures", root / "test_correction.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Models(unittest.TestCase):
    """Verify the bootstrap and scope refusals without requiring root or a server."""

    def test_exact_package_and_review_payloads(self) -> None:
        """Bind both the accepted runtime and its independent verdict artifact."""
        package = parent.verified_payload(
            payload(PLANE / "1063ap-storage-correction"), parent.PACKAGE_SEAL
        )
        review = parent.verified_payload(
            payload(PLANE / "1063ar-independent-review"), parent.REVIEW_SEAL
        )
        self.assertIn("metadata_v3.py", package)
        self.assertEqual(parent.derived_review(review)["verdicts"]["nas-dataset"], "ACCEPT")

    def test_payload_and_namespace_tampering_refused(self) -> None:
        """Reject missing, changed or path-traversing public source before import."""
        original = payload(PLANE / "1063ap-storage-correction")
        changed = copy.deepcopy(original)
        changed["metadata_v3.py"] = base64.b64encode(b"tampered").decode()
        with self.assertRaises(ValueError):
            parent.verified_payload(changed, parent.PACKAGE_SEAL)
        for name in ("../escape", "/escape", "", ".", "C:\\escape"):
            changed = dict(original, **{name: ""})
            with self.subTest(name=name), self.assertRaises(ValueError):
                parent.verified_payload(changed, parent.PACKAGE_SEAL)
        for value in ("../escape", "1" * 31, "A" * 32, "1" * 33):
            with self.assertRaises(ValueError):
                parent.namespace(value)

    def test_unknown_mode_has_no_execution_path(self) -> None:
        """Refuse export, recovery and cleanup before accessing staged files."""
        for mode in ("export", "retry", "cleanup", "install", "destroy"):
            with self.assertRaises(ValueError):
                parent.run({"mode": mode, "namespace": NAMESPACE}, SOURCE)

    def test_bootstrap_hash_gate_and_private_failure_output(self) -> None:
        """Execute only pinned inert source and suppress private exception messages."""
        source = b'def run(packet, source):\n return {"status":"INERT_OK"}\n'
        raw = json.dumps({"source": base64.b64encode(source).decode(), "packet": {}}).encode()
        self.assertEqual(bootstrap.process(raw, parent.sha(source)), (0, {"status": "INERT_OK"}))
        self.assertEqual(bootstrap.process(raw, "0" * 64)[0], 2)
        source = b'def run(packet, source):\n raise ValueError("PRIVATE_TEST_MATERIAL")\n'
        raw = json.dumps({"source": base64.b64encode(source).decode(), "packet": {}}).encode()
        code, result = bootstrap.process(raw, parent.sha(source))
        self.assertEqual(code, 2)
        self.assertEqual(result["status"], "UNKNOWN_NO_RETRY")
        self.assertNotIn("PRIVATE_TEST_MATERIAL", json.dumps(result))
        with patch.object(sys, "dont_write_bytecode", new=False):
            self.assertEqual(bootstrap.process(raw, parent.sha(source))[0], 2)


LINUX_ROOT = os.name == "posix" and os.geteuid() == 0


@unittest.skipUnless(LINUX_ROOT, "actual Linux/root private-file fixture required")
class LinuxFlow(unittest.TestCase):
    """Stage and run the actual parent/core journal flow against only synthetic NAS state."""

    def setUp(self) -> None:
        """Allocate a fresh root-owned fixture and replace only host observation/dispatch."""
        self.temporary = tempfile.TemporaryDirectory(prefix="ra8ci-parent-", dir="/root")
        self.base = Path(self.temporary.name)
        self.clock = [1000]
        self.fixtures = fixture_module()
        self.fake = self.fixtures.FakeNas(self.clock)
        self.source = SOURCE
        self.packet = {
            "mode": "stage",
            "namespace": NAMESPACE,
            "files": payload(PLANE / "1063ap-storage-correction"),
            "review_files": payload(PLANE / "1063ar-independent-review"),
            "host_sha256": parent.digest(self.fake.value["host"]),
        }
        self.patches = [
            patch.dict(os.environ, parent.CHILD_ENVIRONMENT, clear=True),
            patch.object(parent, "BASE", self.base),
            patch.object(parent.time, "time", lambda: self.clock[0]),
            patch.object(parent, "observe", self.observe),
            patch.object(parent, "context", self.context),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self) -> None:
        """Release patch state and remove only this test-owned private tree."""
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def observe(self, modules: types.SimpleNamespace, guard: object) -> dict:
        """Refuse any accidental NAS query while using the accepted synthetic metadata."""
        modules.metadata_v3.query = self.no_query
        return self.fake.collect(guard)

    @staticmethod
    def no_query(_argv: list[str]) -> str:
        """Make unintended real metadata dispatch fail the fixture immediately."""
        message = "NAS query forbidden in fixture"
        raise AssertionError(message)

    def context(self, modules: types.SimpleNamespace, root: Path) -> object:
        """Inject the inert adapter into the real accepted private-journal context."""
        modules.metadata_v3.query = self.no_query
        return modules.transaction_v3.Context(
            root / "package", root / "runtime", parent.PHASE, self.fake, lambda: self.clock[0]
        )

    @property
    def root(self) -> Path:
        """Resolve only this test's fixed parent namespace."""
        return parent.namespace(NAMESPACE)

    def staged(self) -> dict:
        """Produce the real stage tree, then supply the fixture-only exclusion root."""
        result = parent.run(self.packet, self.source)
        (self.root / "exclusion").mkdir(mode=0o700)
        return result

    def ready(self) -> dict:
        """Produce the one fresh private preflight and its public hashes."""
        self.staged()
        return parent.run({"mode": "preflight", "namespace": NAMESPACE}, self.source)

    def applied(self) -> dict:
        """Supply an explicitly inert decision and run the real dataset journal flow."""
        result = self.ready()
        return parent.run(self.apply_packet(result), self.source)

    def apply_packet(self, result: dict) -> dict:
        """Bind a fixture decision to the private preflight's actual public hashes."""
        authority = {
            "contract": "ra8ci-1063ap-apply-v4",
            "phase": parent.PHASE,
            "package_sha256": parent.PACKAGE_SEAL,
            "plan_sha256": result["plan_sha256"],
            "preflight_sha256": result["preflight_sha256"],
            "review_sha256": result["review_sha256"],
            "host_sha256": result["host_sha256"],
            "transaction_id": NAMESPACE,
            "issued": 999,
            "expires": 1050,
        }
        return {"mode": "apply", "namespace": NAMESPACE, "authority": authority}

    def receive_packet(self, applied: dict) -> dict:
        """Bind a distinct inert receive decision to actual returned command hashes."""
        authority = {
            "contract": "ra8ci-1063ap-receive-v4",
            "phase": parent.PHASE,
            "package_sha256": parent.PACKAGE_SEAL,
            "host_sha256": applied["host_sha256"],
            "plan_sha256": applied["plan_sha256"],
            "intent_sha256": applied["intent_sha256"],
            "post_sha256": applied["post_sha256"],
            "commands_sha256": applied["commands_sha256"],
            "issued": 1000,
            "expires": 1050,
        }
        return {"mode": "receive", "namespace": NAMESPACE, "authority": authority}

    def test_normal_flow_captures_only_returned_bundle(self) -> None:
        """Persist the real normal return and publish only its private byte hash."""
        applied = self.applied()
        result = parent.run(self.receive_packet(applied), self.source)
        raw = (self.root / "runtime" / "dataset-predecessor.json").read_bytes()
        self.assertEqual(result["status"], "PARENT_RECEIVED")
        self.assertEqual(result["handoff_sha256"], parent.sha(raw))
        self.assertEqual(json.loads(raw)["receipt"]["status"], "PARENT_RECEIVED")
        self.assertNotIn("datasets", result)
        for path in self.root.rglob("*"):
            self.assertEqual(path.stat().st_uid, 0)
            self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)

    def test_stage_host_mismatch_and_source_tamper(self) -> None:
        """Reject wrong-host observations before staging and changed code before import."""
        self.packet["host_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            parent.run(self.packet, self.source)
        self.assertFalse(self.root.exists())
        self.packet["host_sha256"] = parent.digest(self.fake.value["host"])
        self.staged()
        (self.root / "package" / "metadata_v3.py").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            parent.run({"mode": "preflight", "namespace": NAMESPACE}, self.source)

    def test_stage_and_preflight_replay_refused(self) -> None:
        """Preserve existing stage/preflight bytes without cleanup or replacement."""
        self.ready()
        before = {
            str(p.relative_to(self.root)): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file()
        }
        with self.assertRaises(ValueError):
            parent.run(self.packet, self.source)
        with self.assertRaises(FileExistsError):
            parent.run({"mode": "preflight", "namespace": NAMESPACE}, self.source)
        self.assertEqual(
            before,
            {
                str(p.relative_to(self.root)): p.read_bytes()
                for p in self.root.rglob("*")
                if p.is_file()
            },
        )

    def test_changed_parent_and_boot_refused(self) -> None:
        """Bind every later phase to the staged parent bytes and boot incarnation."""
        self.staged()
        with self.assertRaises(ValueError):
            parent.run({"mode": "preflight", "namespace": NAMESPACE}, b"changed")
        with (
            patch.object(parent, "boot_identity", return_value="0" * 64),
            self.assertRaises(ValueError),
        ):
            parent.run({"mode": "preflight", "namespace": NAMESPACE}, self.source)
        changed = dict(parent.execution_identity(), python_sha256="0" * 64)
        with (
            patch.object(parent, "execution_identity", return_value=changed),
            self.assertRaises(ValueError),
        ):
            parent.run({"mode": "preflight", "namespace": NAMESPACE}, self.source)

    def test_startup_environment_injection_refused(self) -> None:
        """Refuse an injected child Python search path before staging or metadata access."""
        with patch.dict(os.environ, {"PYTHONPATH": "UNTRUSTED"}), self.assertRaises(ValueError):
            parent.run(self.packet, self.source)
        self.assertFalse(self.root.exists())
        self.assertEqual(self.fake.calls, [])

    def test_missing_installed_syscall_refuses_before_staging_success(self) -> None:
        """An unsupported host primitive leaves only a partial private stage, never data work."""
        with patch("ctypes.CDLL", return_value=object()), self.assertRaises(AttributeError):
            parent.run(self.packet, self.source)
        self.assertTrue(self.root.exists())
        self.assertFalse((self.root / "stage.json").exists())
        self.assertEqual(self.fake.calls, [])

    def test_failed_receive_cannot_reconstruct_existing_status_file(self) -> None:
        """An exception before return must never be replaced by file-based acceptance."""
        applied = self.applied()
        original_context = self.context

        def context(modules: types.SimpleNamespace, root: Path) -> object:
            """Inject a failure with misleading retained JSON, not a returned bundle."""
            ctx = original_context(modules, root)

            def failed(value: object) -> dict:
                """Leave inert status evidence and refuse the receive result."""
                with value.runtime.mkdir("receive") as attempt:
                    attempt.create("complete.json", parent.encode({"status": "PARENT_RECEIVED"}))
                message = "inert receive failure"
                raise ValueError(message)

            modules.transaction_v3.receive = failed
            return ctx

        with patch.object(parent, "context", context), self.assertRaises(ValueError):
            parent.run(self.receive_packet(applied), self.source)
        self.assertFalse((self.root / "runtime" / "dataset-predecessor.json").exists())

    def test_handoff_sync_failure_cannot_return_acceptance(self) -> None:
        """Do not report parent success if capturing the normal core return fails."""
        applied = self.applied()
        original_context = self.context

        def context(modules: types.SimpleNamespace, root: Path) -> object:
            """Fault only the parent's handoff capture, after core receive succeeds."""
            ctx = original_context(modules, root)
            create = ctx.runtime.create

            def fail(name: str, raw: bytes) -> None:
                """Refuse a single handoff write without disturbing command evidence."""
                if name == "dataset-predecessor.json":
                    message = "inert handoff persistence failure"
                    raise OSError(message)
                create(name, raw)

            ctx.runtime.create = fail
            return ctx

        with patch.object(parent, "context", context), self.assertRaises(OSError):
            parent.run(self.receive_packet(applied), self.source)
        self.assertFalse((self.root / "runtime" / "dataset-predecessor.json").exists())

    def test_slow_preflight_response_never_reports_freshness(self) -> None:
        """Refuse a preflight whose response construction outlives the readback bound."""
        self.staged()
        original = parent.public

        def delayed(*args: object) -> dict:
            """Advance only after constructing the otherwise valid public response."""
            result = original(*args)
            self.clock[0] = 1061
            return result

        with patch.object(parent, "public", delayed), self.assertRaises(ValueError):
            parent.run({"mode": "preflight", "namespace": NAMESPACE}, self.source)

    def test_slow_apply_response_never_returns_pending_success(self) -> None:
        """Keep expired post-apply acknowledgements UNKNOWN without replay."""
        packet = self.apply_packet(self.ready())
        original = parent.public

        def delayed(*args: object) -> dict:
            """Consume authority after all real mutation/journal work has completed."""
            result = original(*args)
            self.clock[0] = 1050
            return result

        with patch.object(parent, "public", delayed), self.assertRaises(ValueError):
            parent.run(packet, self.source)
        self.assertEqual(len(self.fake.calls), len(self.fixtures.plan(parent.PHASE)["operations"]))

    def test_slow_receive_response_never_returns_parent_acceptance(self) -> None:
        """A stored normal bundle cannot override an expired final public response."""
        packet = self.receive_packet(self.applied())
        original = parent.public

        def delayed(*args: object) -> dict:
            """Advance the clock after private handoff persistence and hashing."""
            result = original(*args)
            self.clock[0] = 1050
            return result

        with patch.object(parent, "public", delayed), self.assertRaises(ValueError):
            parent.run(packet, self.source)
        self.assertTrue((self.root / "runtime" / "dataset-predecessor.json").exists())

    def test_slow_context_close_precedes_final_admission(self) -> None:
        """Do not admit success before the last context cleanup syscall has returned."""
        packet = self.apply_packet(self.ready())
        original = self.context

        def context(modules: types.SimpleNamespace, root: Path) -> object:
            """Delay descriptor closure after the real journal operation completes."""
            ctx = original(modules, root)
            close = ctx.close

            def delayed() -> None:
                """Release actual descriptors before consuming the remaining authority."""
                close()
                self.clock[0] = 1050

            ctx.close = delayed
            return ctx

        with patch.object(parent, "context", context), self.assertRaises(ValueError):
            parent.run(packet, self.source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
