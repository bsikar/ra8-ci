# Standard-library unittest keeps root fixtures independent of extra packages.
# ruff: noqa: PT009, PT027
"""Export-parent protocol, composition and private-journal tests with inert adapters."""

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
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bootstrap  # noqa: E402 -- explicit fixture path under python -I
import export_journal as ej  # noqa: E402 -- explicit fixture path under python -I
import parent_export as parent  # noqa: E402 -- explicit fixture path under python -I

PLANE = HERE.parent
DS_NAMESPACE = "1" * 32
EXP_NAMESPACE = "2" * 32
PARENT_SOURCE = (HERE / "parent_export.py").read_bytes()
JOURNAL_SOURCE = (HERE / "export_journal.py").read_bytes()
OPTIONS = "sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash"
UNRELATED = "raid-z2/unrelated"


def payload(root: Path) -> dict[str, str]:
    """Encode exact public artifact bytes without newline conversion."""
    return {
        p.name: base64.b64encode(p.read_bytes()).decode() for p in root.iterdir() if p.is_file()
    }


def load_file_module(name: str, path: Path) -> types.ModuleType:
    """Load an accepted peer module by exact path without running CLI blocks."""
    if str(path.parent) not in sys.path:
        sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def utc_stamp(epoch: int) -> str:
    """Format synthetic systemd UTC timestamps without consulting the host clock."""
    return datetime.fromtimestamp(epoch, UTC).strftime("[%a %Y-%m-%d %H:%M:%S UTC]")


def zfs_props(kind: str, name: str, guid: str) -> dict:
    """Construct source-preserving ZFS property maps for unrelated snapshot fixtures."""
    return {
        k: {"value": v, "source": "-"}
        for k, v in {"type": kind, "name": name, "guid": guid}.items()
    }


def synthetic_unit(pid: int, start: int, stop: int) -> dict:
    """Model systemd nfs-server.service properties around an exportfs reload."""
    reload_str = (
        "{ path=/usr/sbin/exportfs ; argv[]=/usr/sbin/exportfs -r ; "
        f"start_time={utc_stamp(start)} ; stop_time={utc_stamp(stop)} ; "
        f"pid={pid} ; code=exited ; status=0 ; }}"
    )
    return {
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "exited",
        "CanReload": "yes",
        "Type": "oneshot",
        "Result": "success",
        "ReloadResult": "success",
        "InvocationID": "a" * 32,
        "ActiveEnterTimestamp": utc_stamp(800).strip("[]"),
        "ExecReload": reload_str,
    }


def synthetic_nfs(
    clock_epoch: int, *, exported: bool = False, pid: int = 100, ev_epoch: int = 900
) -> dict:
    """Build a valid BG NFS observation before or after the target export reload."""
    probe_mod = load_file_module(
        "bg_probe_const", PLANE / "1063bg-nfs-event-proof" / "nfs_probe.py"
    )
    unit = synthetic_unit(pid, ev_epoch, ev_epoch)
    exports = [{"path": "/mnt/raid-z2/existing", "details": f"10.0.10.9({OPTIONS})"}]
    backing = {"/mnt/raid-z2/existing": [1, 2, 0, 0, 0o755, True]}
    if exported:
        exports.append({"path": probe_mod.TARGET, "details": f"10.0.10.2({OPTIONS})"})
        backing[probe_mod.TARGET] = [2, 4, 100980, 100980, 0o700, True]
    return {
        "contract": "ra8ci-1063bg-nfs-observation-v1",
        "start": clock_epoch,
        "end": clock_epoch,
        "source_sha256": dict(probe_mod.SOURCES),
        "binary_sha256": {"/usr/bin/systemctl": "b" * 64, "/usr/sbin/exportfs": "c" * 64},
        "unit_files_sha256": dict(probe_mod.UNIT_FILES),
        "unit": unit,
        "invocation": unit["InvocationID"],
        "reload": unit["ExecReload"],
        "service_state": "RUNNING",
        "config": {
            "protocols": ["NFSV4"],
            "allow_nonroot": False,
            "v4_krb": False,
            "v4_krb_enabled": False,
        },
        "clients": {"1": {"status": "confirmed", "address": "10.0.10.9"}},
        "backing": backing,
        "workers": [["201", "10"], ["202", "10"]],
        "threads": 2,
        "exports": exports,
    }


class Models(unittest.TestCase):
    """Verify seals, bootstrap pins and export authority/journal invariants portably."""

    def test_exact_six_dependency_and_review_payloads(self) -> None:
        """Bind AP, AR, BG, BH, BI and BJ manifests and enforce review verdict predicates."""
        ar = parent.verified_payload(payload(PLANE / "1063ar-independent-review"), parent.AR_SEAL)
        bh = parent.verified_payload(
            payload(PLANE / "1063bh-independent-nfs-event-proof"), parent.BH_SEAL
        )
        bj = parent.verified_payload(
            payload(PLANE / "1063bj-independent-catalog-and-nfs-probe"), parent.BJ_SEAL
        )
        parent.verified_payload(payload(PLANE / "1063ap-storage-correction"), parent.AP_SEAL)
        parent.verified_payload(payload(PLANE / "1063bg-nfs-event-proof"), parent.BG_SEAL)
        parent.verified_payload(
            payload(PLANE / "1063bi-snapshot-catalog-continuity"), parent.BI_SEAL
        )
        derived = ej.derived_review(ar, bh, bj)
        self.assertEqual(derived["verdicts"]["nas-export"], "ACCEPT")
        bad_bj = dict(bj)
        verdict = json.loads(bj["verdict.json"])
        verdict["actual_preoperation_installed_compatibility"] = "UNKNOWN_NO_RETRY"
        bad_bj["verdict.json"] = json.dumps(verdict).encode()
        with self.assertRaises(ValueError):
            ej.derived_review(ar, bh, bad_bj)

    def test_payload_namespace_and_collision_refusals(self) -> None:
        """Reject tampered manifests, path traversal names and colliding namespaces."""
        original = payload(PLANE / "1063bi-snapshot-catalog-continuity")
        changed = dict(original, **{"continuity_bridge.py": base64.b64encode(b"bad").decode()})
        with self.assertRaises(ValueError):
            parent.verified_payload(changed, parent.BI_SEAL)
        for name in ("../escape", "/escape", "", ".", "a/b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                parent.verified_payload(dict(original, **{name: ""}), parent.BI_SEAL)
        for bad_ns in ("../x", "1" * 31, "A" * 32, "1" * 33):
            with self.assertRaises(ValueError):
                parent.namespace(bad_ns)
            with self.assertRaises(ValueError):
                parent.dataset_namespace(bad_ns)

    def test_unknown_mode_and_extra_packet_fields_refused(self) -> None:
        """Refuse dataset, retry, cleanup, PVE and extra selector fields before disk access."""
        for mode in ("dataset", "nas-dataset", "retry", "cleanup", "rollback", "pve"):
            with self.assertRaises(ValueError):
                parent.run(
                    {"mode": mode, "namespace": EXP_NAMESPACE}, PARENT_SOURCE, JOURNAL_SOURCE
                )
        for extra in (
            {"mode": "preflight", "namespace": EXP_NAMESPACE, "adapter": "fake"},
            {"mode": "apply", "namespace": EXP_NAMESPACE, "authority": {}},
            {"mode": "receive", "namespace": EXP_NAMESPACE, "authority": {}, "nfs_impact": {}},
        ):
            with self.assertRaises(ValueError):
                parent.run(extra, PARENT_SOURCE, JOURNAL_SOURCE)

    def test_bootstrap_dual_source_pin_and_private_error_suppression(self) -> None:
        """Pin both parent and journal sources and suppress private exception messages."""
        j_src = b"VALUE = 7\n"
        p_src = b'import export_journal\ndef run(p, s, j):\n return {"v": export_journal.VALUE}\n'
        env = {
            "parent_source": base64.b64encode(p_src).decode(),
            "journal_source": base64.b64encode(j_src).decode(),
            "packet": {},
        }
        raw = json.dumps(env).encode()
        self.assertEqual(
            bootstrap.process(raw, parent.sha(p_src), parent.sha(j_src)), (0, {"v": 7})
        )
        self.assertEqual(bootstrap.process(raw, "0" * 64, parent.sha(j_src))[0], 2)
        self.assertEqual(bootstrap.process(raw, parent.sha(p_src), "0" * 64)[0], 2)
        err_src = b'def run(p, s, j):\n raise ValueError("SECRET_EXPORT_PATH")\n'
        err_raw = json.dumps(dict(env, parent_source=base64.b64encode(err_src).decode())).encode()
        code, res = bootstrap.process(err_raw, parent.sha(err_src), parent.sha(j_src))
        self.assertEqual((code, res["status"]), (2, "UNKNOWN_NO_RETRY"))
        self.assertNotIn("SECRET_EXPORT_PATH", json.dumps(res))
        with patch.object(sys, "dont_write_bytecode", new=False):
            self.assertEqual(bootstrap.process(raw, parent.sha(p_src), parent.sha(j_src))[0], 2)

    @staticmethod
    def _load_virtual_modules() -> types.SimpleNamespace:
        """Load verified AP, BI and BG module payloads in-memory."""
        ap = parent.verified_payload(payload(PLANE / "1063ap-storage-correction"), parent.AP_SEAL)
        bi = parent.verified_payload(
            payload(PLANE / "1063bi-snapshot-catalog-continuity"), parent.BI_SEAL
        )
        bg = parent.verified_payload(payload(PLANE / "1063bg-nfs-event-proof"), parent.BG_SEAL)
        return parent.load_modules(ap, bi, bg, Path("/virtual"))

    @staticmethod
    def _approval_record(mods: types.SimpleNamespace, state: dict, impact: dict) -> dict:
        """Build a valid ra8ci-1063bk-apply-v1 approval bound to synthetic state and impact."""
        stage = state["stage"]
        preflight_rec = state["preflight"]
        return {
            "contract": "ra8ci-1063bk-apply-v1",
            "phase": "nas-export",
            "parent_sha256": stage["parent_sha256"],
            "journal_sha256": stage["journal_sha256"],
            "package_sha256": parent.AP_SEAL,
            "continuity_sha256": parent.BI_SEAL,
            "probe_sha256": parent.BG_SEAL,
            "plan_sha256": parent.digest(mods.plan_v3.plan("nas-export")),
            "preflight_sha256": parent.digest(preflight_rec),
            "qualification_sha256": parent.digest(preflight_rec["qualification"]),
            "nfs_before_sha256": parent.digest(preflight_rec["nfs_before"]),
            "nfs_impact_sha256": parent.digest(impact),
            "review_sha256": parent.digest(state["review"]),
            "host_sha256": stage["host_sha256"],
            "transaction_id": EXP_NAMESPACE,
            "issued": 999,
            "expires": 1050,
        }

    @classmethod
    def _authority_fixture(cls) -> tuple[types.SimpleNamespace, dict, dict, dict]:
        """Construct synthetic preflight state, NFS impact and apply authority records."""
        mods = cls._load_virtual_modules()
        corr = load_file_module(
            "ap_corr_ref", PLANE / "1063ap-storage-correction" / "test_correction.py"
        )
        snap = corr.observed(exists=True)
        nfs_obs = synthetic_nfs(1000)
        digests = ej.evidence_digests(snap, nfs_obs)
        stage = {
            "parent_sha256": "1" * 64,
            "journal_sha256": "2" * 64,
            "host_sha256": parent.digest(snap["host"]),
            "namespace": EXP_NAMESPACE,
        }
        review = {
            "contract": "ra8ci-1063ap-independent-review-v4",
            "package_sha256": parent.AP_SEAL,
            "reviewer": "unit",
            "verdicts": {"nas-export": "ACCEPT"},
        }
        preflight_rec = {
            "contract": "ra8ci-1063bk-preflight-v1",
            "phase": "nas-export",
            "snapshot": snap,
            "qualification": {"classification": "UNCHANGED"},
            "nfs_before": nfs_obs,
            "predecessor_sha256": "3" * 64,
            "evidence_digests": digests,
        }
        impact = dict(
            digests,
            contract="ra8ci-1063ap-nfs-impact-v4",
            package_sha256=parent.AP_SEAL,
            host_sha256=stage["host_sha256"],
            accepted_effect="sharing.nfs.create:shared-nfs-server-reload-only",
            issued=999,
            expires=1050,
        )
        state = {"preflight": preflight_rec, "review": review, "stage": stage}
        return mods, state, cls._approval_record(mods, state, impact), impact

    def test_impact_apply_and_receive_authority_bindings(self) -> None:
        """Reject mutated digests, wrong contracts and expired clocks on export decisions."""
        mods, state, approval, impact = self._authority_fixture()
        ej.verify_apply_decision(mods, (approval, impact), state, 1000)
        for key in approval:
            bad = dict(approval, **{key: "wrong"})
            with self.subTest(key=key), self.assertRaises((ValueError, TypeError)):
                ej.verify_apply_decision(mods, (bad, impact), state, 1000)
        bad_impact = dict(impact, client_inventory_sha256="f" * 64)
        bad_app = dict(approval, nfs_impact_sha256=parent.digest(bad_impact))
        with self.assertRaises(ValueError):
            ej.verify_apply_decision(mods, (bad_app, bad_impact), state, 1000)

    def test_retained_and_fresh_nfs_continuity_refusals(self) -> None:
        """Refuse unchanged reload events, client loss, worker restarts and table drift."""
        mods = self._load_virtual_modules()
        before = synthetic_nfs(1000, exported=False, pid=100, ev_epoch=900)
        after = synthetic_nfs(1002, exported=True, pid=101, ev_epoch=1001)
        ej.verify_nfs_post_invariants(mods, before, after)
        fresh = copy.deepcopy(after)
        fresh.update(start=1003, end=1003)
        ej.verify_fresh_nfs_continuity(mods, before, after, fresh)
        for kind in ("second-reload", "client-drop", "worker-change", "export-drift"):
            mutated = copy.deepcopy(fresh)
            if kind == "second-reload":
                mutated["unit"] = synthetic_unit(102, 1003, 1003)
                mutated["reload"] = mutated["unit"]["ExecReload"]
            elif kind == "client-drop":
                mutated["clients"].clear()
            elif kind == "worker-change":
                mutated["workers"] = [["999", "20"]]
            else:
                mutated["exports"].pop()
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                ej.verify_fresh_nfs_continuity(mods, before, after, mutated)


LINUX_ROOT = os.name == "posix" and os.geteuid() == 0


class InertExportAdapter:
    """Simulate NAS metadata and single sharing.nfs.create reload without host I/O."""

    def __init__(self, base_meta: dict, clock: list[int]) -> None:
        """Start from the received dataset state plus one existing unrelated NFS share."""
        self.clock = clock
        self.value = copy.deepcopy(base_meta)
        self.value["exports"]["1"] = {
            "id": 1,
            "path": "/mnt/raid-z2/existing",
            "hosts": ["10.0.10.9"],
            "networks": [],
            "ro": False,
            "maproot_user": None,
            "maproot_group": None,
            "mapall_user": None,
            "mapall_group": None,
            "security": ["SYS"],
            "enabled": True,
            "expose_snapshots": False,
        }
        self.nfs = synthetic_nfs(clock[0], exported=False, pid=100, ev_epoch=900)
        self.calls: list[dict] = []
        self.fail_rc = 0
        self.skip_reload = False
        self.drop_client = False

    def collect_meta(self, guard: object) -> dict:
        """Return synthetic metadata under immediate caller guard validation."""
        guard()
        out = copy.deepcopy(self.value)
        out.update(start=self.clock[0], end=self.clock[0])
        return out

    def collect_nfs(self, _metadata: dict, guard: object) -> dict:
        """Return synthetic NFS probe state under immediate caller guard validation."""
        guard()
        out = copy.deepcopy(self.nfs)
        out.update(start=self.clock[0], end=self.clock[0])
        return out

    def execute(self, operation: dict, guard: object, admit: object) -> tuple[int, bytes, bytes]:
        """Record one fixed sharing.nfs.create call and update synthetic export state."""
        guard()
        admit()
        self.calls.append(operation)
        if self.fail_rc != 0:
            return self.fail_rc, b"private stdout", b"private stderr"
        plan_mod = sys.modules["plan_v3"]
        self.value["exports"]["2"] = dict(id=2, **plan_mod.EXPORT_INPUT)
        pid, ev = (100, 900) if self.skip_reload else (205, self.clock[0])
        self.nfs = synthetic_nfs(self.clock[0], exported=True, pid=pid, ev_epoch=ev)
        if self.drop_client:
            self.nfs["clients"].clear()
        return 0, b'{"id":2}\n', b""

    def close(self) -> None:
        """Match the accepted NasAdapter lifecycle interface."""


def seed_received_dataset_namespace(base: Path, clock: list[int]) -> tuple[bytes, dict]:
    """Run the accepted 1063as fixture once in base to create a real predecessor handoff."""
    as_test = load_file_module("as_test_seed", PLANE / "1063as-parent-dataset" / "test_parent.py")
    flow = as_test.LinuxFlow()
    flow.setUp()
    try:

        def baseline(val: dict) -> None:
            """Include raid-z2 filesystem type and an existing share plus snapshot parent."""
            val["datasets"]["raid-z2"]["type"] = {"value": "filesystem", "source": "-"}
            val["datasets"][UNRELATED] = zfs_props("filesystem", UNRELATED, "11")
            val["datasets"][UNRELATED]["snapshots_changed"] = {"value": "100", "source": "-"}
            val["datasets"][UNRELATED + "@old"] = zfs_props("snapshot", UNRELATED + "@old", "13")
            val["exports"]["1"] = {
                "id": 1,
                "path": "/mnt/raid-z2/existing",
                "hosts": ["10.0.10.9"],
                "networks": [],
                "ro": False,
                "maproot_user": None,
                "maproot_group": None,
                "mapall_user": None,
                "mapall_group": None,
                "security": ["SYS"],
                "enabled": True,
                "expose_snapshots": False,
            }

        flow.fake.collect_mutation = baseline
        with patch.object(as_test.parent, "BASE", base):
            applied = flow.applied()
            as_test.parent.run(flow.receive_packet(applied), flow.source)
        ds_root = base / ("ra8ci-1063as-" + DS_NAMESPACE)
        raw = (ds_root / "runtime" / "dataset-predecessor.json").read_bytes()
        bundle = json.loads(raw)
        current = copy.deepcopy(bundle["fresh"])
        del current["datasets"][UNRELATED + "@old"]
        current["datasets"][UNRELATED + "@s1"] = zfs_props("snapshot", UNRELATED + "@s1", "14")
        current["datasets"][UNRELATED + "@s2"] = zfs_props("snapshot", UNRELATED + "@s2", "15")
        current["datasets"][UNRELATED]["snapshots_changed"]["value"] = "102"
        clock[0] = 1010
        return raw, current
    finally:
        flow.tearDown()


@unittest.skipUnless(LINUX_ROOT, "actual Linux/root private-file fixture required")
class LinuxExportFlow(unittest.TestCase):
    """Exercise stage, preflight, apply and receive in root-private Linux directories."""

    def setUp(self) -> None:
        """Seed a real 1063as dataset handoff with multi-snapshot churn in a temp tree."""
        self.temporary = tempfile.TemporaryDirectory(prefix="ra8ci-export-", dir="/root")
        self.base = Path(self.temporary.name)
        self.clock = [1000]
        self.handoff_raw, mutated_meta = seed_received_dataset_namespace(self.base, self.clock)
        self.adapter = InertExportAdapter(mutated_meta, self.clock)
        self.stage_pkt = {
            "mode": "stage",
            "namespace": EXP_NAMESPACE,
            "dataset_namespace": DS_NAMESPACE,
            "ap_files": payload(PLANE / "1063ap-storage-correction"),
            "ar_files": payload(PLANE / "1063ar-independent-review"),
            "bg_files": payload(PLANE / "1063bg-nfs-event-proof"),
            "bh_files": payload(PLANE / "1063bh-independent-nfs-event-proof"),
            "bi_files": payload(PLANE / "1063bi-snapshot-catalog-continuity"),
            "bj_files": payload(PLANE / "1063bj-independent-catalog-and-nfs-probe"),
            "host_sha256": parent.digest(self.adapter.value["host"]),
            "handoff_sha256": parent.sha(self.handoff_raw),
        }
        self.patches = [
            patch.dict(os.environ, parent.CHILD_ENVIRONMENT, clear=True),
            patch.object(parent, "BASE", self.base),
            patch.object(parent.time, "time", lambda: self.clock[0]),
            patch.object(parent, "observe_meta", self.observe_meta),
            patch.object(parent, "observe_nfs", self.observe_nfs),
            patch.object(parent, "context", self.context),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self) -> None:
        """Stop patches and clean up only this test-owned root temporary directory."""
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def observe_meta(self, modules: types.SimpleNamespace, guard: object) -> dict:
        """Disable live metadata queries and return synthetic NAS state."""
        modules.metadata_v3.query = self.forbid_subprocess
        return self.adapter.collect_meta(guard)

    def observe_nfs(self, modules: types.SimpleNamespace, metadata: dict, guard: object) -> dict:
        """Disable live NFS queries and return synthetic NFS probe state."""
        modules.nfs_probe.query = self.forbid_subprocess
        return self.adapter.collect_nfs(metadata, guard)

    @staticmethod
    def forbid_subprocess(_argv: list[str]) -> bytes:
        """Fail immediately if any live NAS command is attempted inside a fixture."""
        message = "live subprocess forbidden in fixture"
        raise AssertionError(message)

    def context(self, modules: types.SimpleNamespace, root: Path) -> object:
        """Inject InertExportAdapter into the real private-directory Context."""
        modules.metadata_v3.query = self.forbid_subprocess
        modules.nfs_probe.query = self.forbid_subprocess
        return modules.transaction_v3.Context(
            root / "ap", root / "runtime", parent.PHASE, self.adapter, lambda: self.clock[0]
        )

    @property
    def root(self) -> Path:
        """Return the export namespace directory under the temporary base."""
        return parent.namespace(EXP_NAMESPACE)

    def staged(self) -> dict:
        """Run stage and allocate the test-owned sibling exclusion directory."""
        res = parent.run(self.stage_pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        (self.root / "exclusion").mkdir(mode=0o700)
        return res

    def ready(self) -> dict:
        """Run stage followed by preflight."""
        self.staged()
        return parent.run(
            {"mode": "preflight", "namespace": EXP_NAMESPACE}, PARENT_SOURCE, JOURNAL_SOURCE
        )

    def apply_packet(self, pre: dict) -> dict:
        """Construct fresh short-lived apply and NFS impact decisions from preflight hashes."""
        impact = {
            "contract": "ra8ci-1063ap-nfs-impact-v4",
            "package_sha256": parent.AP_SEAL,
            "host_sha256": pre["host_sha256"],
            "exports_sha256": pre["exports_sha256"],
            "installed_metadata_sha256": pre["installed_metadata_sha256"],
            "client_inventory_sha256": pre["client_inventory_sha256"],
            "service_identity_sha256": pre["service_identity_sha256"],
            "accepted_effect": "sharing.nfs.create:shared-nfs-server-reload-only",
            "issued": 1009,
            "expires": 1060,
        }
        authority = {
            "contract": "ra8ci-1063bk-apply-v1",
            "phase": parent.PHASE,
            "parent_sha256": pre["parent_sha256"],
            "journal_sha256": pre["journal_sha256"],
            "package_sha256": parent.AP_SEAL,
            "continuity_sha256": parent.BI_SEAL,
            "probe_sha256": parent.BG_SEAL,
            "plan_sha256": pre["plan_sha256"],
            "preflight_sha256": pre["preflight_sha256"],
            "qualification_sha256": pre["qualification_sha256"],
            "nfs_before_sha256": pre["nfs_before_sha256"],
            "nfs_impact_sha256": parent.digest(impact),
            "review_sha256": pre["review_sha256"],
            "host_sha256": pre["host_sha256"],
            "transaction_id": EXP_NAMESPACE,
            "issued": 1009,
            "expires": 1060,
        }
        return {
            "mode": "apply",
            "namespace": EXP_NAMESPACE,
            "authority": authority,
            "nfs_impact": impact,
        }

    def receive_packet(self, applied: dict) -> dict:
        """Construct a distinct short-lived receive decision bound to apply hashes."""
        authority = {
            "contract": "ra8ci-1063bk-receive-v1",
            "phase": parent.PHASE,
            "parent_sha256": applied["parent_sha256"],
            "journal_sha256": applied["journal_sha256"],
            "package_sha256": parent.AP_SEAL,
            "continuity_sha256": parent.BI_SEAL,
            "probe_sha256": parent.BG_SEAL,
            "host_sha256": applied["host_sha256"],
            "plan_sha256": applied["plan_sha256"],
            "intent_sha256": applied["intent_sha256"],
            "post_sha256": applied["post_sha256"],
            "commands_sha256": applied["commands_sha256"],
            "nfs_post_sha256": applied["nfs_post_sha256"],
            "issued": 1010,
            "expires": 1060,
        }
        return {"mode": "receive", "namespace": EXP_NAMESPACE, "authority": authority}

    def test_normal_four_phase_export_flow_and_receipt_verification(self) -> None:
        """Complete stage, preflight, apply and receive and verify the export receipt."""
        pre = self.ready()
        self.assertEqual(pre["continuity_classification"], "UNRELATED_SNAPSHOT_CATALOG_CHANGED")
        app_pkt = self.apply_packet(pre)
        applied = parent.run(app_pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertEqual(applied["status"], "POSTCHECK_PASS_RECEIVE_PENDING")
        self.assertEqual(len(self.adapter.calls), 1)
        received = parent.run(self.receive_packet(applied), PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertEqual(received["status"], "EXPORT_PARENT_RECEIVED")
        raw = (self.root / "runtime" / "export-receipt.json").read_bytes()
        self.assertEqual(received["handoff_sha256"], parent.sha(raw))
        self.assertNotIn("exports", received)
        self.assertNotIn("10.0.10.9", json.dumps(received))
        for path in self.root.rglob("*"):
            self.assertEqual(path.stat().st_uid, 0)
            self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)
        stage_rec = json.loads((self.root / "stage.json").read_bytes())
        export_bundle = json.loads(raw)
        mods = types.SimpleNamespace(
            **{
                name: sys.modules[name]
                for name in (*parent.AP_MODULES, "continuity_bridge", "nfs_probe")
            }
        )
        ej.verify_export_receipt(
            mods,
            export_bundle,
            app_pkt["nfs_impact"],
            stage_rec,
            (self.adapter.collect_meta(lambda: None), self.adapter.collect_nfs({}, lambda: None)),
        )
        tampered = copy.deepcopy(export_bundle)
        tampered["receipt"]["target_guid"] = "999"
        with self.assertRaises(ValueError):
            ej.verify_export_receipt(
                mods,
                tampered,
                app_pkt["nfs_impact"],
                stage_rec,
                (
                    self.adapter.collect_meta(lambda: None),
                    self.adapter.collect_nfs({}, lambda: None),
                ),
            )

    def test_stage_handoff_host_and_staged_file_tamper_refused(self) -> None:
        """Reject wrong predecessor handoff, wrong host hash and post-stage code edits."""
        bad_handoff = dict(self.stage_pkt, handoff_sha256="0" * 64)
        with self.assertRaises(ValueError):
            parent.run(bad_handoff, PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertFalse(self.root.exists())
        bad_host = dict(self.stage_pkt, host_sha256="0" * 64)
        with self.assertRaises(ValueError):
            parent.run(bad_host, PARENT_SOURCE, JOURNAL_SOURCE)
        self.staged()
        (self.root / "export_journal.py").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            parent.run(
                {"mode": "preflight", "namespace": EXP_NAMESPACE}, PARENT_SOURCE, JOURNAL_SOURCE
            )

    def test_stage_and_preflight_replay_preserve_existing_bytes(self) -> None:
        """Refuse duplicate stage or preflight without overwriting retained private files."""
        self.ready()
        before = {
            str(p.relative_to(self.root)): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file()
        }
        with self.assertRaises(ValueError):
            parent.run(self.stage_pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        with self.assertRaises(FileExistsError):
            parent.run(
                {"mode": "preflight", "namespace": EXP_NAMESPACE}, PARENT_SOURCE, JOURNAL_SOURCE
            )
        after = {
            str(p.relative_to(self.root)): p.read_bytes()
            for p in self.root.rglob("*")
            if p.is_file()
        }
        self.assertEqual(before, after)

    def test_environment_injection_and_identity_drift_refused(self) -> None:
        """Refuse startup injection before staging and boot/libc/source drift afterwards."""
        with (
            patch.dict(os.environ, {"LD_PRELOAD": "/nonexistent/bad.so"}),
            self.assertRaises(ValueError),
        ):
            parent.run(self.stage_pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertFalse(self.root.exists())
        self.staged()
        for kind in ("parent", "journal", "boot", "exec"):
            if kind == "parent":
                with self.assertRaises(ValueError):
                    parent.run(
                        {"mode": "preflight", "namespace": EXP_NAMESPACE}, b"x", JOURNAL_SOURCE
                    )
            elif kind == "journal":
                with self.assertRaises(ValueError):
                    parent.run(
                        {"mode": "preflight", "namespace": EXP_NAMESPACE}, PARENT_SOURCE, b"x"
                    )
            elif kind == "boot":
                with (
                    patch.object(parent, "boot_identity", return_value="0" * 64),
                    self.assertRaises(ValueError),
                ):
                    parent.run(
                        {"mode": "preflight", "namespace": EXP_NAMESPACE},
                        PARENT_SOURCE,
                        JOURNAL_SOURCE,
                    )
            else:
                changed = dict(parent.execution_identity(), libc_sha256="0" * 64)
                with (
                    patch.object(parent, "execution_identity", return_value=changed),
                    self.assertRaises(ValueError),
                ):
                    parent.run(
                        {"mode": "preflight", "namespace": EXP_NAMESPACE},
                        PARENT_SOURCE,
                        JOURNAL_SOURCE,
                    )

    def test_partial_command_failure_preserves_unknown_without_retry(self) -> None:
        """Preserve started/returned evidence and refuse replay or receive when midclt fails."""
        pre = self.ready()
        self.adapter.fail_rc = 1
        pkt = self.apply_packet(pre)
        with self.assertRaises(ValueError):
            parent.run(pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertEqual(len(self.adapter.calls), 1)
        tx = self.root / "runtime" / "transaction"
        nfs_tx = self.root / "runtime" / "nfs-journal"
        self.assertTrue((tx / "0-returned.json").exists())
        self.assertFalse((tx / "postconditions.json").exists())
        self.assertFalse((nfs_tx / "nfs-postconditions.json").exists())
        self.adapter.fail_rc = 0
        with self.assertRaises(FileExistsError):
            parent.run(pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertEqual(len(self.adapter.calls), 1)

    def test_missing_reload_or_client_drop_aborts_before_postconditions(self) -> None:
        """Refuse to publish postconditions if reload did not run or a client dropped."""
        for fault in ("no-reload", "client-drop"):
            with self.subTest(fault=fault):
                self.tearDown()
                self.setUp()
                pre = self.ready()
                if fault == "no-reload":
                    self.adapter.skip_reload = True
                else:
                    self.adapter.drop_client = True
                with self.assertRaises(ValueError):
                    parent.run(self.apply_packet(pre), PARENT_SOURCE, JOURNAL_SOURCE)
                self.assertFalse(
                    (self.root / "runtime" / "transaction" / "postconditions.json").exists()
                )
                self.assertFalse(
                    (self.root / "runtime" / "nfs-journal" / "nfs-postconditions.json").exists()
                )

    def test_preflight_to_apply_drift_refuses_before_command_dispatch(self) -> None:
        """Abort before sharing.nfs.create if clients or reload state changed after preflight."""
        pre = self.ready()
        self.adapter.nfs["clients"]["99"] = {"status": "confirmed", "address": "10.0.10.99"}
        with self.assertRaises(ValueError):
            parent.run(self.apply_packet(pre), PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertEqual(self.adapter.calls, [])

    def test_failed_or_sync_faulted_receive_never_reconstructs_handoff(self) -> None:
        """Never turn a faulted receive or pre-existing complete.json into accepted handoff."""
        applied = parent.run(self.apply_packet(self.ready()), PARENT_SOURCE, JOURNAL_SOURCE)

        def faulted_attempt(env: object, ctx: object, *_args: object) -> dict:
            """Write misleading complete.json and raise before normal bundle return."""
            _ = env
            with ctx.runtime.mkdir("receive") as attempt:
                attempt.create("complete.json", parent.encode({"status": "EXPORT_PARENT_RECEIVED"}))
            message = "inert receive failure"
            raise ValueError(message)

        with (
            patch.object(ej, "execute_receive_attempt", faulted_attempt),
            self.assertRaises(ValueError),
        ):
            parent.run(self.receive_packet(applied), PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertFalse((self.root / "runtime" / "export-receipt.json").exists())

    def test_late_expiry_after_work_or_during_close_refuses_public_success(self) -> None:
        """Refuse public success if clocks expire during response construction or close."""
        pre = self.ready()
        pkt = self.apply_packet(pre)
        original_public = parent.public

        def delayed(*args: object) -> dict:
            """Advance clock past authority expiry after private work completes."""
            res = original_public(*args)
            self.clock[0] = 1060
            return res

        with patch.object(parent, "public", delayed), self.assertRaises(ValueError):
            parent.run(pkt, PARENT_SOURCE, JOURNAL_SOURCE)
        self.assertEqual(len(self.adapter.calls), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
