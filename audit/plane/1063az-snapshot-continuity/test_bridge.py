"""Adversarial pure continuity models; Linux adds real accepted receipt composition."""
# ruff: noqa: PT009, PT027

from __future__ import annotations

import copy
import importlib.util
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import continuity_bridge as bridge  # noqa: E402 -- explicit isolated fixture import

PARENT = "raid-z2/unrelated"
OLD, NEW = PARENT + "@before", PARENT + "@after"


def props(kind: str, name: str, guid: str) -> dict:
    """Build synthetic source-preserving ZFS identities without private names."""
    return {
        k: {"value": v, "source": "-"}
        for k, v in {
            "type": kind,
            "name": name,
            "guid": guid,
        }.items()
    }


def observations() -> tuple[dict, dict, object]:
    """Model a single unrelated replacement while recording historical validation."""
    parent = props("filesystem", PARENT, "11")
    parent["snapshots_changed"] = {"value": "100", "source": "-"}
    old = {
        "datasets": {
            bridge.TARGET: props("filesystem", bridge.TARGET, "12"),
            PARENT: parent,
            OLD: props("snapshot", OLD, "13"),
        },
        "host": {},
        "path": {},
        "mounts": [],
        "exports": {},
        "available": 16 * 1024**4,
    }
    current = copy.deepcopy(old)
    del current["datasets"][OLD]
    current["datasets"][NEW] = props("snapshot", NEW, "14")
    current["datasets"][PARENT]["snapshots_changed"]["value"] = "101"
    calls = []

    def historical(bundle: dict, actual: dict, seal: str) -> None:
        """Record exact original receipt/snapshot/seal coupling in the pure model."""
        calls.append((bundle, actual, seal))

    md = types.SimpleNamespace(
        host_guard=lambda _: None,
        desired=lambda _: None,
        guard_exposure=lambda _: None,
        fresh=lambda _value, _at: None,
        structural=lambda value: {
            k: v for k, v in value.items() if k not in ("start", "end", "available")
        },
    )
    modules = types.SimpleNamespace(
        metadata_v3=md, authority_v3=types.SimpleNamespace(predecessor=historical), calls=calls
    )
    return {"fresh": old, "receipt": {"target_guid": "12"}}, current, modules


class Models(unittest.TestCase):
    """Exercise the continuity policy independently of operating-system dispatch."""

    def test_unchanged_and_exact_replacement(self) -> None:
        """Accept only the exact two documented classifications without authority."""
        bundle, current, modules = observations()
        before = copy.deepcopy((bundle, current))
        result = bridge.qualify(modules, bundle, current)
        self.assertEqual(result["classification"], "ONE_UNRELATED_SNAPSHOT_REPLACEMENT")
        self.assertFalse(result["operation_authority"])
        self.assertNotIn(PARENT, json.dumps(result))
        self.assertEqual((bundle, current), before)
        self.assertEqual(modules.calls[0], (bundle, bundle["fresh"], bridge.AP_SEAL))
        result = bridge.qualify(modules, bundle, copy.deepcopy(bundle["fresh"]))
        self.assertEqual(result["classification"], "UNCHANGED")

    def test_non_dataset_drift_and_capacity_refused(self) -> None:
        """Keep every other structural group and capacity predicate intact."""
        for key in ("host", "path", "mounts", "exports", "new_unknown_field", "available"):
            bundle, current, modules = observations()
            current[key] = 0 if key == "available" else "changed"
            with self.subTest(key=key), self.assertRaises(ValueError):
                bridge.qualify(modules, bundle, current)

    def test_target_and_parent_property_drift_refused(self) -> None:
        """Reject target GUID/ownership-surface and parent stable/unknown property changes."""
        for name in (bridge.TARGET, PARENT):
            for prop in ("guid", "type", "vendor:private", "quota"):
                bundle, current, modules = observations()
                current["datasets"][name][prop] = {"value": "changed", "source": "-"}
                with self.subTest(name=name, prop=prop), self.assertRaises(ValueError):
                    bridge.qualify(modules, bundle, current)

    def test_non_snapshot_addition_and_removal_refused(self) -> None:
        """Filesystem/volume creation or deletion cannot be reclassified as snapshot churn."""
        for side, name in (("old", OLD), ("current", NEW)):
            for kind in ("filesystem", "volume", "unknown"):
                bundle, current, modules = observations()
                values = bundle["fresh"] if side == "old" else current
                values["datasets"][name]["type"]["value"] = kind
                with self.subTest(side=side, kind=kind), self.assertRaises(ValueError):
                    bridge.qualify(modules, bundle, current)

    def test_unpaired_extra_or_cross_parent_changes_refused(self) -> None:
        """Require one distinct replacement under the same existing parent."""
        for change in (
            "extra",
            "missing-removal",
            "missing-addition",
            "different-parent",
            "same-guid",
        ):
            bundle, current, modules = observations()
            if change == "extra":
                current["datasets"][PARENT + "@extra"] = props("snapshot", PARENT + "@extra", "99")
            elif change == "missing-removal":
                current["datasets"][OLD] = copy.deepcopy(bundle["fresh"]["datasets"][OLD])
            elif change == "missing-addition":
                del current["datasets"][NEW]
            elif change == "different-parent":
                del current["datasets"][NEW]
                current["datasets"]["raid-z2/other@new"] = props(
                    "snapshot", "raid-z2/other@new", "14"
                )
            else:
                current["datasets"][NEW]["guid"]["value"] = "13"
            with self.subTest(change=change), self.assertRaises(ValueError):
                bridge.qualify(modules, bundle, current)

    def test_snapshot_clock_and_source_must_advance_exactly(self) -> None:
        """Do not hide source changes, clock regression, equality or malformed values."""
        for value, source in (("100", "-"), ("99", "-"), ("-", "-"), (101, "-"), ("101", "local")):
            bundle, current, modules = observations()
            current["datasets"][PARENT]["snapshots_changed"] = {"value": value, "source": source}
            with self.subTest(value=value, source=source), self.assertRaises(ValueError):
                bridge.qualify(modules, bundle, current)

    def test_target_descendants_and_malformed_snapshot_names_refused(self) -> None:
        """Keep snapshots of the backup target and noncanonical identities outside scope."""
        for name in (
            bridge.TARGET + "@x",
            bridge.TARGET + "/child@x",
            "raid-z2/a/../b@x",
            "raid-z2/a@@x",
            "raid-z2/a@x/y",
            "raid-z2/a@",
            "other/a@x",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                bridge.snapshot_parent(name, props("snapshot", name, "20"))

    def test_historical_validator_and_current_guards_are_mandatory(self) -> None:
        """Propagate every underlying validation failure before qualification output."""
        for owner, name in (
            ("authority_v3", "predecessor"),
            ("metadata_v3", "host_guard"),
            ("metadata_v3", "desired"),
            ("metadata_v3", "guard_exposure"),
            ("metadata_v3", "fresh"),
        ):
            bundle, current, modules = observations()
            with (
                patch.object(getattr(modules, owner), name, side_effect=ValueError("inert")),
                self.subTest(name=name),
                self.assertRaises(ValueError),
            ):
                bridge.qualify(modules, bundle, current)


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "actual Linux/root fixture required")
class AcceptedReceipt(unittest.TestCase):
    """Compose the new policy with an actual accepted runtime fixture receipt."""

    def test_real_private_receipt_then_unrelated_snapshot_replacement(self) -> None:
        """Generate a real journal/handoff before qualifying only its permitted external delta."""
        path = HERE.parent / "1063as-parent-dataset" / "test_parent.py"
        spec = importlib.util.spec_from_file_location("accepted_parent_fixture", path)
        parent_test = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(path.parent))
        spec.loader.exec_module(parent_test)
        fixture = parent_test.LinuxFlow()
        fixture.setUp()
        try:

            def baseline(value: dict) -> None:
                """Retain the same unrelated old snapshot through every inert observation."""
                value["datasets"][PARENT] = props("filesystem", PARENT, "11")
                value["datasets"][PARENT]["snapshots_changed"] = {
                    "value": "100",
                    "source": "-",
                }
                value["datasets"][OLD] = props("snapshot", OLD, "13")

            fixture.fake.collect_mutation = baseline
            applied = fixture.applied()
            parent_test.parent.run(fixture.receive_packet(applied), fixture.source)
            bundle = json.loads(
                (fixture.root / "runtime" / "dataset-predecessor.json").read_bytes()
            )
            current = copy.deepcopy(bundle["fresh"])
            del current["datasets"][OLD]
            current["datasets"][NEW] = props("snapshot", NEW, "14")
            current["datasets"][PARENT]["snapshots_changed"]["value"] = "101"
            modules = types.SimpleNamespace(
                metadata_v3=sys.modules["metadata_v3"], authority_v3=sys.modules["authority_v3"]
            )
            with self.assertRaises(ValueError):
                modules.authority_v3.predecessor(bundle, current, bridge.AP_SEAL)
            result = bridge.qualify(modules, bundle, current)
            self.assertEqual(result["classification"], "ONE_UNRELATED_SNAPSHOT_REPLACEMENT")
            current["datasets"][bridge.TARGET]["guid"]["value"] = "999"
            with self.assertRaises(ValueError):
                bridge.qualify(modules, bundle, current)
        finally:
            fixture.tearDown()


if __name__ == "__main__":
    unittest.main(verbosity=2)
