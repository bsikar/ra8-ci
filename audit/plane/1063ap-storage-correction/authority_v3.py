"""Exact protected decisions, separate receive authority and predecessor lineage."""

from __future__ import annotations

from journal_v3 import verify_retained
from metadata_v3 import desired, fresh, guard_exposure, lineage, structural
from plan_v3 import DATASET, plan
from trusted_fs import digest, require

HASH_LENGTH = 64
TRANSACTION_ID_LENGTH = 32


def deadline(value: dict, now: float) -> None:
    """Reject expired, future or overlong independently retained decisions."""
    require(
        type(value.get("issued")) is int and type(value.get("expires")) is int,
        "integer authority clocks",
    )
    require(
        value["issued"] <= now < value["expires"] <= value["issued"] + 900,
        "expired/future/overlong authority",
    )


def apply_gate(  # noqa: PLR0913 -- keep independent authority bindings explicit
    approval: dict, preflight: dict, review: dict, phase: str, seal: str, now: float
) -> None:
    """Bind a short-lived decision to exact package, plan, review and preflight."""
    require(
        set(approval)
        == {
            "contract",
            "phase",
            "package_sha256",
            "plan_sha256",
            "preflight_sha256",
            "review_sha256",
            "host_sha256",
            "transaction_id",
            "issued",
            "expires",
        },
        "approval fields",
    )
    require(
        approval["contract"] == "ra8ci-1063ap-apply-v4" and approval["phase"] == phase,
        "apply contract/phase",
    )
    deadline(approval, now)
    require(
        approval["package_sha256"] == seal
        and approval["plan_sha256"] == digest(plan(phase))
        and approval["preflight_sha256"] == digest(preflight)
        and approval["review_sha256"] == digest(review),
        "apply bindings",
    )
    require(
        type(approval["transaction_id"]) is str
        and len(approval["transaction_id"]) == TRANSACTION_ID_LENGTH
        and all(c in "0123456789abcdef" for c in approval["transaction_id"]),
        "transaction identity",
    )
    require(
        set(review) == {"contract", "package_sha256", "reviewer", "verdicts"}
        and review["contract"] == "ra8ci-1063ap-independent-review-v4"
        and review["package_sha256"] == seal
        and type(review["reviewer"]) is str
        and review["reviewer"].strip()
        and review["verdicts"].get(phase) == "ACCEPT",
        "independent exact-package acceptance required",
    )
    require(
        set(preflight)
        == {"contract", "phase", "snapshot", "predecessor_sha256", "nfs_impact_sha256"}
        and preflight["contract"] == "ra8ci-1063ap-preflight-v4"
        and preflight["phase"] == phase,
        "preflight schema/phase",
    )
    fresh(preflight["snapshot"], now)
    require(approval["host_sha256"] == digest(preflight["snapshot"]["host"]), "host binding")
    if phase == "nas-dataset":
        require(
            preflight["predecessor_sha256"] is None and preflight["nfs_impact_sha256"] is None,
            "dataset has no export authority",
        )
    else:
        require(
            phase == "nas-export"
            and type(preflight["predecessor_sha256"]) is str
            and type(preflight["nfs_impact_sha256"]) is str,
            "export dependencies",
        )


def receive_gate(  # noqa: PLR0913 -- keep independent receive bindings explicit
    decision: dict, intent: dict, post: dict, command_set: list[dict], seal: str, now: float
) -> None:
    """Require separate current authority for the retained complete command set."""
    require(
        set(decision)
        == {
            "contract",
            "phase",
            "package_sha256",
            "host_sha256",
            "intent_sha256",
            "post_sha256",
            "commands_sha256",
            "plan_sha256",
            "issued",
            "expires",
        },
        "receive decision fields",
    )
    deadline(decision, now)
    require(
        decision["contract"] == "ra8ci-1063ap-receive-v4"
        and decision["phase"] == intent["phase"]
        and decision["package_sha256"] == seal
        and decision["host_sha256"] == intent["host_sha256"]
        and decision["intent_sha256"] == digest(intent)
        and decision["post_sha256"] == digest(post)
        and decision["commands_sha256"] == digest(command_set)
        and decision["plan_sha256"] == digest(plan(intent["phase"])),
        "receive lineage",
    )


def predecessor(bundle: dict, current: dict, seal: str) -> None:
    """Require the complete dataset journal, not a caller's success boolean."""
    receipt, intent = bundle["receipt"], bundle["intent"]
    retained = verify_retained(bundle["journal"], "nas-dataset", seal)
    require(retained["intent"] == intent, "predecessor intent")
    expected = {
        "contract",
        "phase",
        "status",
        "package_sha256",
        "plan_sha256",
        "host_sha256",
        "intent_sha256",
        "post_sha256",
        "commands_sha256",
        "receive_decision_sha256",
        "fresh_after_sha256",
        "target_guid",
        "ended",
        "transaction_id",
        "prepared_epoch",
        "prepared_sha256",
        "admission_epoch",
    }
    require(
        set(receipt) == expected
        and receipt["contract"] == "ra8ci-1063ap-complete-v4"
        and receipt["status"] == "PARENT_RECEIVED"
        and receipt["phase"] == "nas-dataset"
        and receipt["package_sha256"] == seal
        and receipt["plan_sha256"] == digest(plan("nas-dataset"))
        and receipt["host_sha256"] == digest(current["host"])
        and receipt["intent_sha256"] == digest(intent)
        and receipt["post_sha256"] == digest(retained["post"])
        and receipt["commands_sha256"] == digest(retained["commands"])
        and receipt["receive_decision_sha256"] == digest(bundle["decision"])
        and receipt["fresh_after_sha256"] == digest(bundle["fresh"])
        and receipt["transaction_id"] == intent["transaction_id"],
        "predecessor receipt schema/lineage",
    )
    prepared = dict(receipt)
    for field in ("ended", "admission_epoch", "prepared_sha256"):
        del prepared[field]
    prepared.update(contract="ra8ci-1063ap-prepared-v4", status="RECEIVE_PREPARED")
    require(
        prepared == bundle["prepared"] and receipt["prepared_sha256"] == digest(prepared),
        "prepared receipt lineage",
    )
    require(
        receipt["prepared_epoch"] <= receipt["admission_epoch"] <= receipt["ended"],
        "receipt preparation/publication/durability chronology",
    )
    receive_gate(
        bundle["decision"],
        intent,
        retained["post"],
        retained["commands"],
        seal,
        receipt["admission_epoch"],
    )
    receive_gate(
        bundle["decision"], intent, retained["post"], retained["commands"], seal, receipt["ended"]
    )
    fresh(bundle["fresh"], receipt["ended"])
    desired(current)
    guard_exposure(current)
    require(
        receipt["target_guid"] == current["datasets"][DATASET]["guid"]["value"], "predecessor GUID"
    )
    lineage(retained["after"], bundle["fresh"])
    require(structural(retained["after"]) == structural(bundle["fresh"]), "predecessor fresh drift")
    require(
        structural(bundle["fresh"]) == structural(current), "dataset receipt no longer matches host"
    )


def nfs_impact(value: dict, current: dict, seal: str, now: float) -> None:
    """Bind the separately accepted shared reload effect to specific evidence."""
    required = {
        "contract",
        "package_sha256",
        "host_sha256",
        "exports_sha256",
        "installed_metadata_sha256",
        "client_inventory_sha256",
        "service_identity_sha256",
        "accepted_effect",
        "issued",
        "expires",
    }
    require(
        set(value) == required and value["contract"] == "ra8ci-1063ap-nfs-impact-v4",
        "separate concrete NFS impact decision required",
    )
    deadline(value, now)
    require(
        value["accepted_effect"] == "sharing.nfs.create:shared-nfs-server-reload-only"
        and value["package_sha256"] == seal
        and value["host_sha256"] == digest(current["host"])
        and value["exports_sha256"] == digest(current["exports"]),
        "NFS impact scope",
    )
    for key in ("installed_metadata_sha256", "client_inventory_sha256", "service_identity_sha256"):
        require(
            type(value[key]) is str
            and len(value[key]) == HASH_LENGTH
            and all(c in "0123456789abcdef" for c in value[key])
            and value[key] != "0" * 64,
            "NFS installed evidence digest",
        )
