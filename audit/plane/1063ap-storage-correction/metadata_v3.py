"""Local-only public metadata, stable definition preservation and lineage guards.

No collection occurs on import. Full definitions stay in root-private journals.
Only explicit hashes/counts are suitable for public handoff.
"""

from __future__ import annotations

import json
import os

if os.name == "posix":
    import grp
    import pwd
import subprocess
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from plan_v3 import DATASET, EXPORT_INPUT, HOST_UID, TARGET, TIB
from trusted_fs import Directory, digest, require, sha

# Explicit exact property names, not patterns. Every other property, including
# unknown installed/user properties and their source, is preserved by default.
READBACK_SECONDS = 60
SUPPORTED_VERSION = "TrueNAS-25.04.0"

VOLATILE_DATASET = {
    "available",
    "used",
    "referenced",
    "logicalused",
    "logicalreferenced",
    "usedbychildren",
    "usedbydataset",
    "usedbyrefreservation",
    "usedbysnapshots",
    "compressratio",
    "refcompressratio",
    "written",
    "usedbyreceive",
    "userrefs",
    "keystatus",
    "receive_resume_token",
    "inconsistent",
}
# No stable export field excluded. locked is middleware's computed accessibility
# state and is checked separately false on the target. It is not configuration.
VOLATILE_EXPORT = {"locked"}


def stable_datasets(raw: dict) -> dict:
    """Keep unknown stable properties and sources; exclude enumerated counters."""
    require(type(raw) is dict, "dataset map")
    return {
        name: {k: v for k, v in props.items() if k not in VOLATILE_DATASET}
        for name, props in raw.items()
    }


def stable_exports(rows: list[dict]) -> dict:
    """Preserve every stable export field under its numeric identity."""
    result = {}
    for row in rows:
        require(type(row.get("id")) is int and row["id"] > 0, "export identity")
        key = str(row["id"])
        require(key not in result, "duplicate export ID")
        result[key] = {k: v for k, v in row.items() if k not in VOLATILE_EXPORT}
    return result


def related(a: str, b: str) -> bool:
    """Reject ambiguous paths before testing ancestor or descendant exposure."""
    require(type(a) is str and a.startswith("/") and "\\" not in a, "absolute public path")
    require(type(b) is str and b.startswith("/") and "\\" not in b, "absolute public path")
    for value in (a, b):
        require(
            ".." not in value.split("/")
            and "//" not in value
            and str(PurePosixPath(value)) == value,
            "noncanonical path",
        )
    return a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/")


def paths(row: dict) -> list[str]:
    """Include singular paths, historical paths and export aliases."""
    values = (
        ([row["path"]] if "path" in row else []) + row.get("paths", []) + row.get("aliases", [])
    )
    require(values and all(type(x) is str for x in values), "export path/alias schema")
    return values


def guard_exposure(s: dict, allow_export: bool = False) -> None:
    """Reject overlapping exports, bind aliases and mismatched mount identities."""
    expected = []
    for row in s["exports"].values():
        overlaps = any(related(p, TARGET) for p in paths(row))
        if overlaps:
            require(
                allow_export
                and row.get("path") == TARGET
                and not row.get("paths")
                and not row.get("aliases"),
                "ancestor/descendant/alias export exposure",
            )
            expected.append(row)
    require(len(expected) == (1 if allow_export else 0), "target export count")
    if expected:
        row = expected[0]
        require(
            all(k in row and row[k] == v for k, v in EXPORT_INPUT.items()),
            "full mapping/export payload differs",
        )
        require(s["target_locked"] is False, "target export locked")
    mounts = s["mounts"]
    target = [
        m
        for m in mounts
        if m["source"] == DATASET
        or (related(m["target"], TARGET) and m["target"].startswith(TARGET))
    ]
    require(
        len(target) == (1 if DATASET in s["datasets"] else 0),
        "dataset bind/descendant/mount aliases",
    )
    if target:
        m = target[0]
        require(
            m["source"] == DATASET
            and m["target"] == TARGET
            and m["root"] == "/"
            and m["fstype"] == "zfs",
            "target ZFS identity",
        )
        require(s["path"]["chain"][-1][2] == str(m["id"]), "descriptor mount ID differs")
    parent = [m for m in mounts if m["target"] == "/mnt/raid-z2"]
    require(
        len(parent) == 1
        and parent[0]["source"] == "raid-z2"
        and parent[0]["fstype"] == "zfs"
        and parent[0]["root"] == "/",
        "parent mount identity",
    )
    parent_fd = s["path"]["chain"][-2 if s["path"]["exists"] else -1]
    require(str(parent_fd[2]) == str(parent[0]["id"]), "parent descriptor mount differs")


def value(s: dict, name: str, prop: object) -> str:
    """Read a named ZFS property from its source-preserving projection."""
    return s["datasets"][name][prop]["value"]


def host_guard(s: dict) -> None:
    """Require the pinned release, pool health and unused numeric identity."""
    require(
        s["host"]["version"] == SUPPORTED_VERSION and s["health"] == "ONLINE", "host/version/health"
    )
    require(value(s, "raid-z2", "encryption") == "off", "parent encryption")
    require(s["uid_free"] is True and s["gid_free"] is True, "numeric identity collision")


def desired(s: dict, owned: bool = True) -> None:
    """Check the exact dataset configuration and optional ownership postcondition."""
    require(DATASET in s["datasets"], "dataset absent")
    want = {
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
    }
    require(all(value(s, DATASET, k) == v for k, v in want.items()), "dataset stable properties")
    guid = value(s, DATASET, "guid")
    require(guid.isdecimal() and int(guid) > 0, "dataset GUID")
    require(s["path"]["exists"], "dataset path missing")
    if owned:
        require(
            (s["path"]["uid"], s["path"]["gid"], s["path"]["mode"]) == (HOST_UID, HOST_UID, 0o700),
            "ownership",
        )


def structural(s: dict) -> dict:
    # available and acquisition clocks are separately admitted/bounded.
    """Remove only acquisition clocks and separately admitted available bytes."""
    return {k: v for k, v in s.items() if k not in ("available", "start", "end")}


def lineage(a: dict, b: dict) -> None:
    """Require dataset GUID, stable properties and mounted ancestry continuity."""
    require(a["host"] == b["host"], "host/schema/binary identity changed")
    require(a["datasets"][DATASET] == b["datasets"][DATASET], "GUID/property replacement")
    require(a["path"]["chain"] == b["path"]["chain"], "path/ancestor/mount replacement")
    require(a["mounts"] == b["mounts"], "mount replacement/alias")


def created_identity(before: dict, created: dict | None) -> None:
    """Admit the one additive dataset before either descriptor mutation."""
    host_guard(created)
    desired(created, owned=False)
    guard_exposure(created)
    require(before["host"] == created["host"], "creation host drift")
    require(created["available"] >= 15 * TIB, "creation capacity floor")
    require(
        {k: v for k, v in created["datasets"].items() if k != DATASET} == before["datasets"],
        "creation changed existing datasets",
    )
    require(before["exports"] == created["exports"], "creation changed exports")
    require(before["path"]["chain"] == created["path"]["chain"][:-1], "creation parent drift")
    require(
        [m for m in created["mounts"] if m["source"] != DATASET] == before["mounts"],
        "creation mount delta",
    )


def preconditions(s: dict, phase: str) -> None:
    """Admit only a fresh collision-free dataset or receipt-bound export phase."""
    host_guard(s)
    guard_exposure(s)
    if phase == "nas-dataset":
        require(
            s["available"] >= 27 * TIB
            and DATASET not in s["datasets"]
            and s["path"]["exists"] is False,
            "dataset admission/collision",
        )
    elif phase == "nas-export":
        desired(s)
        require(s["available"] >= 15 * TIB, "15 TiB post-reservation floor")
    else:
        message = "NAS only"
        raise ValueError(message)


def postconditions(before: dict, after: dict, phase: str, created: dict | None = None) -> None:
    """Prove the expected additive delta while preserving existing definitions."""
    host_guard(after)
    require(before["host"] == after["host"], "host/schema/binary changed")
    require(after["available"] >= 15 * TIB, "post-reservation floor")
    desired(after)
    guard_exposure(after, phase == "nas-export")
    if phase == "nas-dataset":
        require(DATASET not in before["datasets"], "not additive dataset")
        require(
            {k: v for k, v in after["datasets"].items() if k != DATASET} == before["datasets"],
            "old stable dataset drift",
        )
        require(before["exports"] == after["exports"], "old stable export drift")
        require(created is not None, "created identity checkpoint required")
        lineage(created, after)
        require(before["path"]["chain"] == after["path"]["chain"][:-1], "parent path replacement")
        require(
            [m for m in after["mounts"] if m["source"] != DATASET] == before["mounts"],
            "unrelated mount delta",
        )
    else:
        lineage(before, after)
        require(before["datasets"] == after["datasets"], "export changed dataset properties")
        additions = set(after["exports"]) - set(before["exports"])
        require(
            len(additions) == 1 and set(before["exports"]) <= set(after["exports"]),
            "one additive export ID only",
        )
        new_id = next(iter(additions))
        require(
            all(after["exports"][k] == v for k, v in before["exports"].items()),
            "old full export definition drift",
        )
        require(after["exports"][new_id]["path"] == TARGET, "wrong added export")


def fresh(s: dict, now: float) -> None:
    """Bound actual readback duration and age; reject future observations."""
    require(all(type(s[k]) in (int, float) for k in ("start", "end")), "actual readback clocks")
    require(
        0 <= s["end"] - s["start"] <= READBACK_SECONDS and 0 <= now - s["end"] <= READBACK_SECONDS,
        "slow/stale/future readback",
    )


def query(argv: list[str]) -> str:
    """Capture metadata privately and stop on the first unsuccessful command."""
    p = subprocess.run(  # noqa: S603 -- internal absolute read-only metadata argv
        argv, capture_output=True, timeout=60, check=False
    )
    require(p.returncode == 0, "metadata unavailable; UNKNOWN no retry")
    return p.stdout.decode("utf-8")


def parse_version(raw: str) -> str:
    """Accept the installed plain CLI string or its exact JSON-string equivalent."""
    value = raw.strip()
    if value == SUPPORTED_VERSION:
        return value
    decoded = json.loads(value)
    require(type(decoded) is str and decoded == SUPPORTED_VERSION, "unsupported NAS version")
    return decoded


def mount_table() -> list[dict]:
    """Retain ZFS aliases and every mount at or below the target path."""

    def unescape(s: str) -> str:
        """Decode the kernel mountinfo escapes before comparing path identities."""
        for a, b in [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")]:
            s = s.replace(a, b)
        return s

    rows = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        a, b = left.split(), right.split()
        # Include ALL mounts under target (even non-ZFS overlays) and ZFS aliases.
        target = unescape(a[4])
        if b[0] == "zfs" or target == TARGET or target.startswith(TARGET + "/"):
            rows.append(
                {
                    "id": a[0],
                    "parent": a[1],
                    "device": a[2],
                    "root": unescape(a[3]),
                    "target": target,
                    "options": a[5],
                    "fstype": b[0],
                    "source": unescape(b[1]),
                    "super": b[2],
                }
            )
    return sorted(rows, key=lambda r: (r["target"], r["id"]))


def snapshot(guard: Callable[[], None] = lambda: None) -> dict:
    # This function is a future NAS-only collector. Fixtures replace it entirely.
    """Acquire local public metadata with an authority check at every command."""
    start = time.time()

    def checked_query(argv: list[str]) -> str:
        """Recheck authority immediately before each fixed local metadata command."""
        guard()
        return query(argv)

    raw = {}
    for line in checked_query(
        ["/usr/sbin/zfs", "get", "-Hp", "-r", "-o", "name,property,value,source", "all", "raid-z2"]
    ).splitlines():
        name, prop, val, source = line.split("\t")
        require(prop not in raw.setdefault(name, {}), "duplicate dataset property")
        raw[name][prop] = {"value": val, "source": source}
    # zfs get name is not portable: inject exact map identity into the full surface.
    for name, props in raw.items():
        props["name"] = {"value": name, "source": "-"}
    exports_raw = json.loads(
        checked_query(["/usr/bin/midclt", "call", "sharing.nfs.query", "[]", "{}"])
    )
    exports = stable_exports(exports_raw)
    methods = json.loads(checked_query(["/usr/bin/midclt", "call", "core.get_methods"]))

    binary = {
        p: sha(Path(p).read_bytes())
        for p in ["/usr/bin/midclt", "/usr/sbin/zfs", "/usr/sbin/zpool"]
    }
    host = {
        "version": parse_version(checked_query(["/usr/bin/midclt", "call", "system.version"])),
        "node": os.uname().nodename,
        "pool_guid": checked_query(
            ["/usr/sbin/zpool", "get", "-Hp", "-o", "value", "guid", "raid-z2"]
        ).strip(),
        "schema_sha256": digest(
            {k: methods[k] for k in ("pool.dataset.create", "sharing.nfs.create")}
        ),
        "binaries": binary,
    }
    exists = os.path.lexists(TARGET)
    with Directory(
        TARGET if exists else str(Path(TARGET).parent),
        owner=(os.lstat(TARGET).st_uid if exists else 0),
    ) as d:
        if exists:
            require(d.owner in (0, HOST_UID), "unexpected target owner")
        st = os.fstat(d.fd)
        path = {
            "exists": exists,
            "chain": d.ids,
            "uid": st.st_uid,
            "gid": st.st_gid,
            "mode": st.st_mode & 0o7777,
        }
    result = {
        "host": host,
        "datasets": stable_datasets(raw),
        "exports": exports,
        "target_locked": next(
            (r.get("locked", False) for r in exports_raw if r.get("path") == TARGET), False
        ),
        "mounts": mount_table(),
        "path": path,
        "available": int(
            checked_query(
                ["/usr/sbin/zfs", "get", "-Hp", "-o", "value", "available", "raid-z2"]
            ).strip()
        ),
        "health": checked_query(
            ["/usr/sbin/zpool", "list", "-H", "-o", "health", "raid-z2"]
        ).strip(),
        "uid_free": not any(x.pw_uid == HOST_UID for x in pwd.getpwall()),
        "gid_free": not any(x.gr_gid == HOST_UID for x in grp.getgrall()),
        "start": start,
        "end": time.time(),
    }
    fresh(result, time.time())
    guard()
    return result
