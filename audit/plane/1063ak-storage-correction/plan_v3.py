"""Fixed NAS-only v3 plan and slash-delimited policy. No execution or import I/O."""

from __future__ import annotations

import copy

from trusted_fs import encode

TIB, GIB = 1024**4, 1024**3
DATASET = "raid-z2/ra8ci-pgbackrest"
TARGET = "/mnt/" + DATASET
HOST_UID = 100980
DATASET_INPUT = {
    "name": DATASET,
    "type": "FILESYSTEM",
    "quota": 12 * TIB,
    "reservation": 12 * TIB,
    "refquota": 0,
    "refreservation": 0,
    "compression": "OFF",
    "deduplication": "OFF",
    "sync": "STANDARD",
    "atime": "OFF",
    "recordsize": "1M",
    "acltype": "POSIX",
    "inherit_encryption": True,
    "encryption": False,
}
EXPORT_INPUT = {
    "path": TARGET,
    "hosts": ["10.0.10.2"],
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


def plan(phase: str) -> dict:
    """Render only the fixed NAS operations; exclude PVE and guest execution."""
    if phase == "nas-dataset":
        ops = [
            {
                "kind": "command",
                "argv": [
                    "/usr/bin/midclt",
                    "call",
                    "pool.dataset.create",
                    encode(DATASET_INPUT).decode().strip(),
                ],
            },
            {"kind": "fchown", "path": TARGET, "uid": HOST_UID, "gid": HOST_UID},
            {"kind": "fchmod", "path": TARGET, "mode": 0o700},
        ]
    elif phase == "nas-export":
        ops = [
            {
                "kind": "command",
                "argv": [
                    "/usr/bin/midclt",
                    "call",
                    "sharing.nfs.create",
                    encode(EXPORT_INPUT).decode().strip(),
                ],
            }
        ]
    else:
        message = "NAS phases only; no PVE execution path"
        raise ValueError(message)
    return {
        "contract": "ra8ci-1063ak-plan-v3",
        "phase": phase,
        "host": "truenas",
        "operations": ops,
        "policy_version": 3,
        "status": "UNAPPLIED_REVIEW_REQUIRED",
    }


def capacity(available: object) -> dict:
    """Keep capacity admission separate from retention and recovery guarantees."""
    if type(available) is not int or available < 0:
        message = "integer available required"
        raise ValueError(message)
    base = 32 * 250 * GIB + 2 * TIB
    return {
        "quota_bytes": 12 * TIB,
        "reservation_bytes": 12 * TIB,
        "retained_31_full_bytes": 31 * 250 * GIB,
        "full_images_bytes": 32 * 250 * GIB,
        "wal_budget_bytes": 2 * TIB,
        "overhead_bytes": base * 15 // 100,
        "reclaim_slack_bytes": 12 * TIB - base - base * 15 // 100,
        "admission_bytes": 27 * TIB,
        "post_reservation_floor_bytes": 15 * TIB,
        "recovery_budget_bytes": 3 * TIB,
        "recovery_budget_reserved": False,
        "retention_guaranteed": False,
        "available_bytes": available,
        "remaining_after_reservation_bytes": available - 12 * TIB,
        "remaining_after_reservation_and_recovery_budget_bytes": available - 15 * TIB,
        "admissible": available >= 27 * TIB,
    }


def policy() -> dict:
    """Render exact static identities with slash-delimited object and list scope."""
    bucket = "arn:aws:s3:::ra8ci-pgbackrest"
    result = []
    for label, name, actions in [
        (
            "Writer",
            "writer",
            [
                "s3:GetObject",
                "s3:PutObject",
                "s3:DeleteObject",
                "s3:AbortMultipartUpload",
                "s3:ListMultipartUploadParts",
            ],
        ),
        ("RestoreReader", "restore-reader", ["s3:GetObject"]),
    ]:
        principal = {"AWS": "arn:aws:iam::000000000000:user/ra8ci-pgbackrest-" + name}
        result += [
            {
                "Sid": label + "Objects",
                "Effect": "Allow",
                "Principal": principal,
                "Action": actions,
                "Resource": [bucket + "/ra8ci-control/*"],
            },
            {
                "Sid": label + "List",
                "Effect": "Allow",
                "Principal": principal,
                "Action": ["s3:ListBucket"],
                "Resource": [bucket],
                "Condition": {"StringLike": {"s3:prefix": ["ra8ci-control/", "ra8ci-control/*"]}},
            },
            {
                "Sid": label + "Location",
                "Effect": "Allow",
                "Principal": principal,
                "Action": ["s3:GetBucketLocation"],
                "Resource": [bucket],
            },
        ]
    result.append(
        {
            "Sid": "WriterMultipartList",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::000000000000:user/ra8ci-pgbackrest-writer"},
            "Action": ["s3:ListBucketMultipartUploads"],
            "Resource": [bucket],
            "Condition": {"StringLike": {"s3:prefix": ["ra8ci-control/", "ra8ci-control/*"]}},
        }
    )
    return copy.deepcopy({"Version": "2012-10-17", "Statement": result})
