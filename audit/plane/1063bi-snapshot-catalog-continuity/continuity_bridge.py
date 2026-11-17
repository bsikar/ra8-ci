"""Pure bounded snapshot-catalog continuity qualification; no disk or host operations."""

from __future__ import annotations

import hashlib
import json
import time

AP_SEAL = "ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80"
TARGET = "raid-z2/ra8ci-pgbackrest"
MAX_SNAPSHOT_CHANGES = 256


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
    """Keep original receipt immutable; qualify only bounded unrelated snapshot-catalog changes."""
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

    def kind(properties: dict) -> str:
        """Separate snapshot catalog entries without relaxing any other object type."""
        value = properties["type"]["value"]
        require(type(value) is str and bool(value), "ZFS object type required")
        return value

    a_snap = {name for name in a if kind(a[name]) == "snapshot"}
    b_snap = {name for name in b if kind(b[name]) == "snapshot"}
    a_other, b_other = set(a) - a_snap, set(b) - b_snap
    require(a_other == b_other, "non-snapshot object membership changed")
    added, removed = b_snap - a_snap, a_snap - b_snap
    replaced = {name for name in a_snap & b_snap if a[name]["guid"] != b[name]["guid"]}
    require(
        len(added) + len(removed) + 2 * len(replaced) <= MAX_SNAPSHOT_CHANGES,
        "snapshot catalog delta exceeds reviewed bound",
    )
    touched = set()
    for names, values in ((added | replaced, b), (removed | replaced, a)):
        for name in names:
            parent = snapshot_parent(name, values[name])
            require(parent in a_other and parent in b_other, "existing snapshot parent required")
            require(
                kind(a[parent]) in ("filesystem", "volume") and kind(b[parent]) == kind(a[parent]),
                "stable filesystem or volume snapshot parent required",
            )
            touched.add(parent)
    require(
        all(a[name] == b[name] for name in (a_snap & b_snap) - replaced),
        "existing snapshot properties changed without replacement GUID",
    )
    clocks = set()
    for name in a_other:
        if a[name] == b[name]:
            continue
        require(
            name != TARGET
            and not name.startswith(TARGET + "/")
            and kind(a[name]) in ("filesystem", "volume"),
            "unrelated snapshot-clock parent required",
        )
        require(
            {k: v for k, v in a[name].items() if k != "snapshots_changed"}
            == {k: v for k, v in b[name].items() if k != "snapshots_changed"},
            "parent stable properties changed",
        )
        x, y = a[name]["snapshots_changed"], b[name]["snapshots_changed"]
        require(
            {k: v for k, v in x.items() if k != "value"}
            == {k: v for k, v in y.items() if k != "value"}
            and type(x["value"]) is str
            and type(y["value"]) is str
            and x["value"].isdecimal()
            and y["value"].isdecimal()
            and int(y["value"]) > int(x["value"]),
            "strictly advancing snapshot clock required",
        )
        clocks.add(name)
    require(touched <= clocks, "catalog mutation lacks parent snapshot clock advance")
    require(len(clocks) <= MAX_SNAPSHOT_CHANGES, "snapshot clock delta exceeds reviewed bound")
    classification = "UNCHANGED" if a == b else "UNRELATED_SNAPSHOT_CATALOG_CHANGED"
    result = {
        "contract": "ra8ci-1063bi-continuity-v1",
        "classification": classification,
        "snapshot_added_count": len(added),
        "snapshot_removed_count": len(removed),
        "snapshot_replaced_count": len(replaced),
        "clock_parent_count": len(clocks),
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
