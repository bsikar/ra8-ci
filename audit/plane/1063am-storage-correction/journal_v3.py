"""Validate exact retained command transitions without dispatch or filesystem access."""

from __future__ import annotations

from metadata_v3 import created_identity, fresh, postconditions, preconditions
from plan_v3 import plan
from trusted_fs import digest, require

HASH_LENGTH = 64


def expected_names(phase: str) -> set[str]:
    """Enumerate every required command transition and checkpoint."""
    names = {"intent.json", "before.json", "after.json", "postconditions.json"}
    if phase == "nas-dataset":
        names.add("created.json")
    for i in range(len(plan(phase)["operations"])):
        names.update({f"{i}-started.json", f"{i}-returned.json"})
    return names


def verify_retained(journal: dict, phase: str, seal: str) -> dict:
    """Validate the complete journal before trusting any retained success status."""
    require(set(journal) == expected_names(phase), "complete exact command-record set")
    intent, before, after, post = [
        journal[n] for n in ("intent.json", "before.json", "after.json", "postconditions.json")
    ]
    require(
        set(intent)
        == {
            "contract",
            "phase",
            "package_sha256",
            "plan_sha256",
            "host_sha256",
            "approval_sha256",
            "preflight_sha256",
            "review_sha256",
            "transaction_id",
            "started",
            "status",
        },
        "intent schema",
    )
    require(
        intent["contract"] == "ra8ci-1063am-intent-v4"
        and intent["phase"] == phase
        and intent["package_sha256"] == seal
        and intent["plan_sha256"] == digest(plan(phase))
        and intent["host_sha256"] == digest(before["host"])
        and intent["status"] == "STARTED_UNKNOWN",
        "retained intent scope",
    )
    preconditions(before, phase)
    fresh(before, intent["started"])
    require(before["end"] <= intent["started"], "intent predates acquired preflight")
    created = journal.get("created.json")
    if created is not None:
        created_identity(before, created)
    postconditions(before, after, phase, created)
    commands = []
    previous_end = intent["started"]
    for i, operation in enumerate(plan(phase)["operations"]):
        started, returned = journal[f"{i}-started.json"], journal[f"{i}-returned.json"]
        require(
            set(started) == {"index", "operation_sha256", "intent_sha256", "at"}
            and started["index"] == i
            and started["operation_sha256"] == digest(operation)
            and started["intent_sha256"] == digest(intent),
            "command start binding",
        )
        require(
            set(returned)
            == {
                "index",
                "started_sha256",
                "rc",
                "ended",
                "stdout_sha256",
                "stderr_sha256",
                "stdout_bytes",
                "stderr_bytes",
            }
            and returned["index"] == i
            and returned["started_sha256"] == digest(started)
            and type(returned["rc"]) is int
            and returned["rc"] == 0
            and previous_end <= started["at"] <= returned["ended"],
            "command return binding/order",
        )
        for stream in ("stdout", "stderr"):
            value = returned[stream + "_sha256"]
            require(
                type(value) is str
                and len(value) == HASH_LENGTH
                and all(c in "0123456789abcdef" for c in value)
                and type(returned[stream + "_bytes"]) is int
                and returned[stream + "_bytes"] >= 0,
                "bounded command evidence",
            )
        previous_end = returned["ended"]
        commands.append({"started": started, "returned": returned})
    if created is not None:
        require(
            commands[0]["returned"]["ended"]
            <= created["start"]
            <= created["end"]
            <= commands[1]["started"]["at"],
            "created checkpoint command chronology",
        )
        fresh(created, commands[1]["started"]["at"])
    require(
        set(post)
        == {
            "contract",
            "phase",
            "status",
            "intent_sha256",
            "before_sha256",
            "after_sha256",
            "created_sha256",
            "commands_sha256",
            "ended",
        }
        and post["contract"] == "ra8ci-1063am-post-v4"
        and post["phase"] == phase
        and post["status"] == "POSTCHECK_PASS_RECEIVE_PENDING"
        and post["intent_sha256"] == digest(intent)
        and post["before_sha256"] == digest(before)
        and post["after_sha256"] == digest(after)
        and post["created_sha256"] == (digest(created) if created is not None else None)
        and post["commands_sha256"] == digest(commands)
        and previous_end <= after["start"] <= post["ended"],
        "postcondition receipt binding",
    )
    fresh(after, post["ended"])
    return {
        "intent": intent,
        "before": before,
        "after": after,
        "post": post,
        "created": created,
        "commands": commands,
    }
