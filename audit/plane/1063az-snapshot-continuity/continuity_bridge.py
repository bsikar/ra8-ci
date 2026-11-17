"""Pure bounded continuity qualification; no imports from disk or host operations."""

from __future__ import annotations

import hashlib
import json
import time

AP_SEAL = "ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80"
TARGET = "raid-z2/ra8ci-pgbackrest"
PAIR_COUNT = 1


def require(ok: bool, message: str) -> None:
    """Reject any difference outside the independently reviewed snapshot policy."""
    if not ok:
        raise ValueError(message)


def digest(value: object) -> str:
    """Match the original received bundle's canonical encoding."""
    return hashlib.sha256(
        (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    ).hexdigest()


def snapshot_parent(name: str, properties: dict) -> str:
    """Admit an actual snapshot identity outside the backup target and descendants."""
    require(type(name) is str and name.count("@") == 1, "snapshot name required")
    parent, suffix = name.split("@")
    require(
        (parent == "raid-z2" or parent.startswith("raid-z2/"))
        and all(part not in ("", ".", "..") for part in parent.split("/"))
        and suffix not in ("", ".", "..")
        and "/" not in suffix
        and parent != TARGET
        and not parent.startswith(TARGET + "/"),
        "unrelated canonical snapshot required",
    )
    require(
        properties["type"]["value"] == "snapshot" and properties["name"]["value"] == name,
        "snapshot type and identity required",
    )
    guid = properties["guid"]["value"]
    require(type(guid) is str and guid.isdecimal() and int(guid) > 0, "snapshot GUID required")
    return parent


def qualify(modules: object, bundle: dict, current: dict) -> dict:
    """Keep original receipt immutable; qualify only one unrelated snapshot replacement."""
    md, auth = modules.metadata_v3, modules.authority_v3
    old = bundle["fresh"]
    # Historical validation uses its recorded receive clocks, not a new authority.
    auth.predecessor(bundle, old, AP_SEAL)
    md.host_guard(current)
    md.desired(current)
    md.guard_exposure(current)
    md.fresh(current, time.time())
    require(current["available"] >= 15 * 1024**4, "current capacity floor")
    before, after = md.structural(old), md.structural(current)
    require(
        {k: v for k, v in before.items() if k != "datasets"}
        == {k: v for k, v in after.items() if k != "datasets"},
        "non-dataset structural drift",
    )
    a, b = old["datasets"], current["datasets"]
    require(a[TARGET] == b[TARGET], "backup target must be exactly unchanged")
    kind = "UNCHANGED"
    if a != b:
        added, removed = set(b) - set(a), set(a) - set(b)
        require(len(added) == len(removed) == PAIR_COUNT, "one snapshot replacement only")
        new_name, old_name = next(iter(added)), next(iter(removed))
        parent = snapshot_parent(new_name, b[new_name])
        require(snapshot_parent(old_name, a[old_name]) == parent, "same snapshot parent required")
        require(
            a[old_name]["guid"]["value"] != b[new_name]["guid"]["value"],
            "distinct replacement GUID required",
        )
        require(parent in a and parent in b, "existing snapshot parent required")
        require(
            a[parent]["type"]["value"] in ("filesystem", "volume")
            and b[parent]["type"] == a[parent]["type"],
            "stable filesystem or volume parent required",
        )
        require(
            {k: v for k, v in a[parent].items() if k != "snapshots_changed"}
            == {k: v for k, v in b[parent].items() if k != "snapshots_changed"},
            "parent stable properties changed",
        )
        x, y = a[parent]["snapshots_changed"], b[parent]["snapshots_changed"]
        require(
            {k: v for k, v in x.items() if k != "value"}
            == {k: v for k, v in y.items() if k != "value"}
            and type(x["value"]) is str
            and type(y["value"]) is str
            and x["value"].isdecimal()
            and y["value"].isdecimal()
            and int(y["value"]) > int(x["value"]),
            "strictly increasing snapshot clock with unchanged source required",
        )
        require(
            all(a[name] == b[name] for name in set(a) & set(b) if name != parent),
            "unrelated existing dataset changed",
        )
        kind = "ONE_UNRELATED_SNAPSHOT_REPLACEMENT"
    result = {
        "contract": "ra8ci-1063az-continuity-v1",
        "classification": kind,
        "original_handoff_sha256": digest(bundle),
        "original_receipt_sha256": digest(bundle["receipt"]),
        "retained_structural_sha256": digest(before),
        "current_structural_sha256": digest(after),
        "target_guid": bundle["receipt"]["target_guid"],
        "operation_authority": False,
    }
    md.fresh(current, time.time())
    return result


if __name__ == "__main__":
    message = "Pure UNAPPLIED qualification library; no operational CLI or authority."
    raise SystemExit(message)
