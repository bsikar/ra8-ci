"""Guarded export authority, dual-journal transitions and NFS continuity checks.

Pure/guarded helper library for parent_export.py; no operational CLI or import I/O.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import types
    from pathlib import Path

AP_SEAL = "ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80"
AR_SEAL = "75df31c2de990c9b240a7e42872aba67bcdfc6dd25ccb0d6bfbda2852281531a"
BG_SEAL = "1f1fbe215cbb3234ff218be6915602b9eae4f4f9c34b131de249cf0da49e7cfa"
BH_SEAL = "4bb7580d8da87b2c9c683c34cccc005e93671b1898156259f96b5fd7b208eeca"
BI_SEAL = "a94d68410e96f33c1fdd3cc2c2c00d3e8d4d1a4666b8e08fb41c196b71c7439f"
BJ_SEAL = "1e2d826ab0746a398bbb31146a94c3bfc60e24497e9c3a88573743e785367b7f"
PHASE = "nas-export"
NFS_JOURNAL_NAMES = {
    "continuity.json",
    "nfs-before.json",
    "nfs-after.json",
    "nfs-postconditions.json",
}
NFS_INVARIANT_FIELDS = (
    "source_sha256",
    "binary_sha256",
    "unit_files_sha256",
    "invocation",
    "config",
    "workers",
    "threads",
)


def require(ok: bool, message: str) -> None:
    """Refuse without a recovery, overwrite or secondary operation."""
    if not ok:
        raise ValueError(message)


def sha(raw: bytes) -> str:
    """Bind source and payload bytes without decoding or newline conversion."""
    return hashlib.sha256(raw).hexdigest()


def encode(value: object) -> bytes:
    """Match the accepted runtime's canonical authority encoding."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(value: object) -> str:
    """Bind a structured parent input to its exact canonical bytes."""
    return sha(encode(value))


def derived_review(
    ar_files: dict[str, bytes], bh_files: dict[str, bytes], bj_files: dict[str, bytes]
) -> dict:
    """Derive export acceptance only when AR, BH and BJ independent verdicts all hold."""
    ar = json.loads(ar_files["verdict.json"])
    bh = json.loads(bh_files["verdict.json"])
    bj = json.loads(bj_files["verdict.json"])
    require(
        ar["package_sha256"] == AP_SEAL
        and ar["verdicts"] == {"dataset": "ACCEPT", "export": "WITHHELD", "topology": "DESIGN_ONLY"}
        and ar["live_authority"] is False,
        "bounded AR runtime review",
    )
    require(
        bh["candidate_seal"] == BG_SEAL
        and bh["pure_policy_fixture_verdict"] == "ACCEPT"
        and bh["operation_authority"] is False,
        "bounded BH probe review",
    )
    require(
        bj["candidate_seal"] == BI_SEAL
        and bj["bg_seal"] == BG_SEAL
        and bj["bh_seal"] == BH_SEAL
        and bj["pure_policy_fixture_verdict"] == "ACCEPT"
        and bj["actual_preoperation_installed_compatibility"]
        == "PASS_INSTALLED_PREOP_COMPATIBILITY"
        and bj["operation_authority"] is False,
        "bounded BJ continuity and pre-operation compatibility review",
    )
    return {
        "contract": "ra8ci-1063ap-independent-review-v4",
        "package_sha256": AP_SEAL,
        "reviewer": f"composed_export_reviews:{AR_SEAL}:{BH_SEAL}:{BJ_SEAL}",
        "verdicts": {"nas-dataset": "ACCEPT", "nas-export": "ACCEPT", "topology": "DESIGN_ONLY"},
    }


def evidence_digests(metadata: dict, nfs_obs: dict) -> dict[str, str]:
    """Bind deterministic NFS metadata, client inventory and service identity digests."""
    meta_keys = (
        "source_sha256",
        "binary_sha256",
        "unit_files_sha256",
        "config",
        "backing",
        "exports",
    )
    svc_keys = ("invocation", "service_state", "workers", "threads")
    return {
        "exports_sha256": digest(metadata["exports"]),
        "installed_metadata_sha256": digest({k: nfs_obs[k] for k in meta_keys}),
        "client_inventory_sha256": digest(nfs_obs["clients"]),
        "service_identity_sha256": digest({k: nfs_obs[k] for k in svc_keys}),
    }


def verify_impact_binding(
    modules: types.SimpleNamespace, impact: dict, metadata: dict, nfs_obs: dict, now: float
) -> None:
    """Check the AP v4 NFS impact schema plus exact BG probe evidence digests."""
    modules.authority_v3.nfs_impact(impact, metadata, AP_SEAL, now)
    digests = evidence_digests(metadata, nfs_obs)
    require(all(impact[k] == v for k, v in digests.items()), "NFS impact probe digest mismatch")


def verify_apply_decision(
    modules: types.SimpleNamespace, decisions: tuple[dict, dict], state: dict, now: float
) -> None:
    """Validate short-lived export apply authority and concrete NFS impact bindings."""
    approval, impact = decisions
    preflight_rec, review, stage = state["preflight"], state["review"], state["stage"]
    expected = {
        "contract": "ra8ci-1063bk-apply-v1",
        "phase": PHASE,
        "parent_sha256": stage["parent_sha256"],
        "journal_sha256": stage["journal_sha256"],
        "package_sha256": AP_SEAL,
        "continuity_sha256": BI_SEAL,
        "probe_sha256": BG_SEAL,
        "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
        "preflight_sha256": digest(preflight_rec),
        "qualification_sha256": digest(preflight_rec["qualification"]),
        "nfs_before_sha256": digest(preflight_rec["nfs_before"]),
        "nfs_impact_sha256": digest(impact),
        "review_sha256": digest(review),
        "host_sha256": stage["host_sha256"],
        "transaction_id": stage["namespace"],
    }
    require(set(approval) == set(expected) | {"issued", "expires"}, "export apply fields")
    modules.authority_v3.deadline(approval, now)
    require(all(approval[k] == v for k, v in expected.items()), "export apply bindings")
    require(
        review["contract"] == "ra8ci-1063ap-independent-review-v4"
        and review["package_sha256"] == AP_SEAL
        and review["verdicts"].get(PHASE) == "ACCEPT",
        "export review verdict",
    )
    modules.metadata_v3.fresh(preflight_rec["snapshot"], now)
    modules.nfs_probe.fresh(preflight_rec["nfs_before"], now)
    verify_impact_binding(
        modules, impact, preflight_rec["snapshot"], preflight_rec["nfs_before"], now
    )


def verify_receive_decision(
    modules: types.SimpleNamespace, decision: dict, retained_state: dict, stage: dict, now: float
) -> None:
    """Require separate current authority bound to retained command and NFS postconditions."""
    expected = {
        "contract": "ra8ci-1063bk-receive-v1",
        "phase": PHASE,
        "parent_sha256": stage["parent_sha256"],
        "journal_sha256": stage["journal_sha256"],
        "package_sha256": AP_SEAL,
        "continuity_sha256": BI_SEAL,
        "probe_sha256": BG_SEAL,
        "host_sha256": stage["host_sha256"],
        "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
        "intent_sha256": digest(retained_state["intent"]),
        "post_sha256": digest(retained_state["post"]),
        "commands_sha256": digest(retained_state["commands"]),
        "nfs_post_sha256": digest(retained_state["nfs_post"]),
    }
    require(set(decision) == set(expected) | {"issued", "expires"}, "export receive fields")
    modules.authority_v3.deadline(decision, now)
    require(all(decision[k] == v for k, v in expected.items()), "export receive bindings")


def verify_nfs_post_invariants(
    modules: types.SimpleNamespace, nfs_before: dict, nfs_after: dict
) -> None:
    """Verify structural reload postconditions independently of current wall-clock age."""
    probe = modules.nfs_probe
    require(
        0 <= nfs_before["end"] - nfs_before["start"] <= probe.SECONDS
        and 0 <= nfs_after["end"] - nfs_after["start"] <= probe.SECONDS,
        "retained NFS readback duration",
    )
    probe.unit_health(nfs_before["unit"])
    probe.unit_health(nfs_after["unit"], completed=True)
    for item in (nfs_before, nfs_after):
        require(
            item["reload"] == item["unit"]["ExecReload"]
            and item["invocation"] == item["unit"]["InvocationID"]
            and item["service_state"] == "RUNNING",
            "retained NFS observation binding",
        )
    for field in NFS_INVARIANT_FIELDS:
        require(nfs_before[field] == nfs_after[field], "retained shared NFS identity changed")
    old_ev = probe.event_identity(nfs_before["unit"])
    new_ev = probe.event_identity(nfs_after["unit"])
    require(
        old_ev != new_ev
        and new_ev[1] >= math.floor(nfs_before["end"])
        and new_ev[2] <= nfs_after["end"],
        "retained reload event interval",
    )
    require(
        all(nfs_after["clients"].get(k) == v for k, v in nfs_before["clients"].items())
        and all(nfs_after["backing"].get(k) == v for k, v in nfs_before["backing"].items()),
        "retained client or backing drift",
    )
    old_rows = Counter(digest(row) for row in nfs_before["exports"])
    new_rows = Counter(digest(row) for row in nfs_after["exports"])
    require(not old_rows - new_rows and sum((new_rows - old_rows).values()) == 1, "export delta")


def verify_retained_nfs(
    modules: types.SimpleNamespace, nfs_journal: dict, retained: dict, impact: dict
) -> dict:
    """Validate retained continuity, NFS observations and published NFS postconditions."""
    require(set(nfs_journal) == NFS_JOURNAL_NAMES, "complete exact NFS journal set")
    continuity = nfs_journal["continuity.json"]
    nfs_before = nfs_journal["nfs-before.json"]
    nfs_after = nfs_journal["nfs-after.json"]
    nfs_post = nfs_journal["nfs-postconditions.json"]
    verify_nfs_post_invariants(modules, nfs_before, nfs_after)
    cmd_end = retained["commands"][0]["returned"]["ended"]
    require(
        nfs_before["end"] <= retained["intent"]["started"]
        and cmd_end <= nfs_after["start"] <= nfs_after["end"] <= nfs_post["ended"],
        "NFS journal chronology",
    )
    expected = {
        "contract": "ra8ci-1063bk-nfs-post-v1",
        "phase": PHASE,
        "status": "NFS_RELOAD_VERIFIED_RECEIVE_PENDING",
        "intent_sha256": digest(retained["intent"]),
        "post_sha256": digest(retained["post"]),
        "commands_sha256": digest(retained["commands"]),
        "continuity_sha256": digest(continuity),
        "nfs_before_sha256": digest(nfs_before),
        "nfs_after_sha256": digest(nfs_after),
        "nfs_impact_sha256": digest(impact),
    }
    require(set(nfs_post) == set(expected) | {"ended"}, "NFS postcondition fields")
    require(all(nfs_post[k] == v for k, v in expected.items()), "NFS postcondition binding")
    return {
        "continuity": continuity,
        "nfs_before": nfs_before,
        "nfs_after": nfs_after,
        "nfs_post": nfs_post,
    }


def verify_fresh_nfs_continuity(
    modules: types.SimpleNamespace, nfs_before: dict, nfs_after: dict, fresh_nfs: dict
) -> None:
    """Require unchanged service/worker/export identity and preserved clients during receive."""
    probe = modules.nfs_probe
    probe.unit_health(fresh_nfs["unit"], completed=True)
    require(
        probe.event_identity(fresh_nfs["unit"]) == probe.event_identity(nfs_after["unit"]),
        "unexpected reload event after apply",
    )
    for field in (*NFS_INVARIANT_FIELDS, "service_state", "backing"):
        require(fresh_nfs[field] == nfs_after[field], "receive NFS identity or backing drift")
    require(
        all(fresh_nfs["clients"].get(k) == v for k, v in nfs_before["clients"].items())
        and all(fresh_nfs["clients"].get(k) == v for k, v in nfs_after["clients"].items()),
        "NFS client dropped or changed before receive",
    )
    require(
        Counter(digest(row) for row in fresh_nfs["exports"])
        == Counter(digest(row) for row in nfs_after["exports"]),
        "active exportfs table changed before receive",
    )


def execute_export_operation(
    ctx: object, modules: types.SimpleNamespace, tx: object, guards: tuple, intent: dict
) -> tuple[dict, dict]:
    """Record and dispatch the single fixed sharing.nfs.create command without retry."""
    guard, admit = guards
    ops = modules.plan_v3.plan(PHASE)["operations"]
    require(len(ops) == 1 and ops[0]["kind"] == "command", "single fixed export command")
    operation = ops[0]

    def dispatch_guard() -> None:
        """Recheck authority and pinned transaction directory immediately before mutation."""
        guard()
        tx.validate()

    guard()
    tx.validate()
    started = {
        "index": 0,
        "operation_sha256": digest(operation),
        "intent_sha256": digest(intent),
        "at": ctx.clock(),
    }
    tx.create("0-started.json", encode(started))
    rc, stdout, stderr = ctx.adapter.execute(operation, dispatch_guard, admit)
    returned = {
        "index": 0,
        "started_sha256": digest(started),
        "rc": rc,
        "ended": ctx.clock(),
        "stdout_sha256": sha(stdout),
        "stderr_sha256": sha(stderr),
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
    }
    tx.create("0-returned.json", encode(returned))
    require(type(rc) is int and rc == 0, "partial UNKNOWN; preserve without retry/cleanup")
    guard()
    return started, returned


def collect_apply_baseline(
    env: types.SimpleNamespace, ctx: object, bundle: dict, preflight_rec: dict, guard: object
) -> tuple[dict, dict, dict]:
    """Acquire and lock fresh pre-export metadata, continuity and NFS probe state."""
    modules = env.modules
    guard()
    current = env.observe_meta(modules, guard)
    modules.metadata_v3.fresh(current, ctx.clock())
    guard()
    modules.metadata_v3.preconditions(current, PHASE)
    require(
        modules.metadata_v3.structural(current)
        == modules.metadata_v3.structural(preflight_rec["snapshot"]),
        "fresh preflight structural mismatch",
    )
    continuity = modules.continuity_bridge.qualify(modules, bundle, current)
    nfs_before = env.observe_nfs(modules, current, guard)
    require(
        evidence_digests(current, nfs_before) == preflight_rec["evidence_digests"]
        and modules.nfs_probe.event_identity(nfs_before["unit"])
        == modules.nfs_probe.event_identity(preflight_rec["nfs_before"]["unit"]),
        "NFS state drifted between preflight and apply",
    )
    guard()
    return current, continuity, nfs_before


def publish_export_journals(
    ctx: object, modules: types.SimpleNamespace, dirs: tuple, records: dict, guards: tuple
) -> tuple[dict, dict]:
    """Validate and atomically publish both AP and NFS postcondition journals."""
    tx, nfs_tx = dirs
    guard, admit = guards
    intent, current, after = records["intent"], records["current"], records["after"]
    commands = [{"started": records["started"], "returned": records["returned"]}]
    post = {
        "contract": "ra8ci-1063ap-post-v4",
        "phase": PHASE,
        "status": "POSTCHECK_PASS_RECEIVE_PENDING",
        "intent_sha256": digest(intent),
        "before_sha256": digest(current),
        "after_sha256": digest(after),
        "created_sha256": None,
        "commands_sha256": digest(commands),
        "ended": ctx.clock(),
    }
    journal = {
        "intent.json": intent,
        "before.json": current,
        "0-started.json": records["started"],
        "0-returned.json": records["returned"],
        "after.json": after,
        "postconditions.json": post,
    }
    checked = modules.journal_v3.verify_retained(journal, PHASE, AP_SEAL)
    tx.create("after.json", encode(after))
    nfs_tx.create("nfs-after.json", encode(records["nfs_after"]))
    nfs_post = {
        "contract": "ra8ci-1063bk-nfs-post-v1",
        "phase": PHASE,
        "status": "NFS_RELOAD_VERIFIED_RECEIVE_PENDING",
        "intent_sha256": digest(intent),
        "post_sha256": digest(post),
        "commands_sha256": digest(commands),
        "continuity_sha256": digest(records["continuity"]),
        "nfs_before_sha256": digest(records["nfs_before"]),
        "nfs_after_sha256": digest(records["nfs_after"]),
        "nfs_impact_sha256": digest(records["impact"]),
        "ended": ctx.clock(),
    }
    nfs_journal = {
        "continuity.json": records["continuity"],
        "nfs-before.json": records["nfs_before"],
        "nfs-after.json": records["nfs_after"],
        "nfs-postconditions.json": nfs_post,
    }
    verify_retained_nfs(modules, nfs_journal, checked, records["impact"])
    guard()
    modules.metadata_v3.fresh(after, ctx.clock())
    modules.nfs_probe.fresh(records["nfs_after"], ctx.clock())
    tx.publish("postconditions.json", encode(post), admit)
    nfs_tx.publish("nfs-postconditions.json", encode(nfs_post), admit)
    admit()
    return checked, nfs_post


def make_apply_guards(
    ctx: object, modules: types.SimpleNamespace, decisions: tuple[dict, dict], state: dict
) -> tuple:
    """Construct coupled clock-admission and full-state guards for export apply."""
    authority, impact = decisions
    preflight_rec = state["preflight"]

    def admit() -> float:
        """Check authority deadlines and preflight freshness adjacent to dispatch."""
        now = ctx.clock()
        modules.authority_v3.deadline(authority, now)
        modules.authority_v3.deadline(impact, now)
        modules.metadata_v3.fresh(preflight_rec["snapshot"], now)
        modules.nfs_probe.fresh(preflight_rec["nfs_before"], now)
        return now

    def guard() -> None:
        """Recheck staged bytes, lock inode and unexpired apply/impact decisions."""
        ctx.base_guard()
        verify_apply_decision(modules, decisions, state, ctx.clock())
        admit()

    return guard, admit


def run_apply_transaction(
    env: types.SimpleNamespace,
    ctx: object,
    decisions: tuple[dict, dict],
    state: dict,
    guards: tuple,
) -> tuple[dict, dict, dict, dict]:
    """Execute the single export command and verify post-reload state inside journals."""
    modules = env.modules
    authority, impact = decisions
    current, continuity, nfs_before = state["baseline"]
    guard, _admit = guards
    with ctx.runtime.mkdir("transaction") as tx, ctx.runtime.mkdir("nfs-journal") as nfs_tx:
        intent = {
            "contract": "ra8ci-1063ap-intent-v4",
            "phase": PHASE,
            "package_sha256": AP_SEAL,
            "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
            "host_sha256": digest(current["host"]),
            "approval_sha256": digest(authority),
            "preflight_sha256": digest(state["preflight"]),
            "review_sha256": digest(state["review"]),
            "transaction_id": authority["transaction_id"],
            "started": ctx.clock(),
            "status": "STARTED_UNKNOWN",
        }
        tx.create("intent.json", encode(intent))
        tx.create("before.json", encode(current))
        nfs_tx.create("continuity.json", encode(continuity))
        nfs_tx.create("nfs-before.json", encode(nfs_before))
        started, returned = execute_export_operation(ctx, modules, tx, guards, intent)
        guard()
        after = env.observe_meta(modules, guard)
        modules.metadata_v3.fresh(after, ctx.clock())
        modules.metadata_v3.postconditions(current, after, PHASE)
        nfs_after = env.observe_nfs(modules, after, guard)
        modules.nfs_probe.postconditions(nfs_before, nfs_after)
        records = {
            "intent": intent,
            "current": current,
            "after": after,
            "started": started,
            "returned": returned,
            "continuity": continuity,
            "nfs_before": nfs_before,
            "nfs_after": nfs_after,
            "impact": impact,
        }
        checked, nfs_post = publish_export_journals(ctx, modules, (tx, nfs_tx), records, guards)
    return after, nfs_after, checked, nfs_post


def load_retained_export(
    modules: types.SimpleNamespace, root: Path, stage: dict, auth_state: tuple
) -> tuple[tuple, tuple, dict, dict, object, object]:
    """Load and validate immutable AP and NFS journals against original apply clocks."""
    approval, impact, preflight_rec, review = auth_state
    tx = modules.trusted_fs.Directory(root / "runtime" / "transaction", private=True)
    nfs_tx = modules.trusted_fs.Directory(root / "runtime" / "nfs-journal", private=True)
    expected_tx = modules.journal_v3.expected_names(PHASE)
    require({p.name for p in tx.path.iterdir()} == expected_tx, "partial/extra journal")
    require({p.name for p in nfs_tx.path.iterdir()} == NFS_JOURNAL_NAMES, "partial/extra NFS")
    raw_tx = {name: tx.read(name) for name in expected_tx}
    raw_nfs = {name: nfs_tx.read(name) for name in NFS_JOURNAL_NAMES}
    journal = {name: json.loads(val) for name, val in raw_tx.items()}
    nfs_journal = {name: json.loads(val) for name, val in raw_nfs.items()}
    retained = modules.journal_v3.verify_retained(journal, PHASE, AP_SEAL)
    retained_nfs = verify_retained_nfs(modules, nfs_journal, retained, impact)
    require(
        modules.metadata_v3.structural(retained["before"])
        == modules.metadata_v3.structural(preflight_rec["snapshot"]),
        "original fresh preflight lineage",
    )
    intent, post = retained["intent"], retained["post"]
    state = {"preflight": preflight_rec, "review": review, "stage": stage}
    for at in (
        intent["started"],
        post["ended"],
        retained["commands"][0]["started"]["at"],
        retained["commands"][0]["returned"]["ended"],
        retained_nfs["nfs_post"]["ended"],
    ):
        verify_apply_decision(modules, (approval, impact), state, at)
    require(
        intent["approval_sha256"] == digest(approval)
        and intent["preflight_sha256"] == digest(preflight_rec)
        and intent["review_sha256"] == digest(review)
        and intent["transaction_id"] == stage["namespace"] == approval["transaction_id"],
        "original apply authority lineage",
    )
    return (raw_tx, raw_nfs), (journal, nfs_journal), retained, retained_nfs, tx, nfs_tx


def build_prepared_export(
    ctx: object, modules: types.SimpleNamespace, stage: dict, decision: dict, state: dict
) -> dict:
    """Build the prepared export receipt bound to fresh post-reload observations."""
    retained, retained_nfs = state["retained"], state["retained_nfs"]
    fresh_meta, fresh_nfs = state["fresh_meta"], state["fresh_nfs"]
    new_id = next(iter(set(fresh_meta["exports"]) - set(retained["before"]["exports"])))
    return {
        "contract": "ra8ci-1063bk-prepared-v1",
        "phase": PHASE,
        "status": "RECEIVE_PREPARED",
        "parent_sha256": stage["parent_sha256"],
        "journal_sha256": stage["journal_sha256"],
        "package_sha256": AP_SEAL,
        "continuity_sha256": BI_SEAL,
        "probe_sha256": BG_SEAL,
        "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
        "host_sha256": digest(fresh_meta["host"]),
        "predecessor_handoff_sha256": stage["handoff_sha256"],
        "intent_sha256": digest(retained["intent"]),
        "post_sha256": digest(retained["post"]),
        "commands_sha256": digest(retained["commands"]),
        "nfs_post_sha256": digest(retained_nfs["nfs_post"]),
        "receive_decision_sha256": digest(decision),
        "fresh_after_sha256": digest(fresh_meta),
        "fresh_nfs_sha256": digest(fresh_nfs),
        "target_guid": fresh_meta["datasets"][modules.plan_v3.DATASET]["guid"]["value"],
        "target_export_sha256": digest(fresh_meta["exports"][new_id]),
        "prepared_epoch": ctx.clock(),
        "transaction_id": retained["intent"]["transaction_id"],
    }


def collect_receive_fresh(
    env: types.SimpleNamespace, ctx: object, retained_pair: tuple[dict, dict], guard: object
) -> tuple[dict, dict]:
    """Observe and validate fresh post-reload metadata and NFS state during receive."""
    modules = env.modules
    retained, retained_nfs = retained_pair
    guard()
    fresh_meta = env.observe_meta(modules, guard)
    modules.metadata_v3.fresh(fresh_meta, ctx.clock())
    modules.metadata_v3.postconditions(retained["before"], fresh_meta, PHASE)
    modules.metadata_v3.lineage(retained["after"], fresh_meta)
    require(
        modules.metadata_v3.structural(fresh_meta)
        == modules.metadata_v3.structural(retained["after"]),
        "receive metadata structural drift",
    )
    fresh_nfs = env.observe_nfs(modules, fresh_meta, guard)
    verify_fresh_nfs_continuity(
        modules, retained_nfs["nfs_before"], retained_nfs["nfs_after"], fresh_nfs
    )
    return fresh_meta, fresh_nfs


def execute_receive_attempt(
    env: types.SimpleNamespace,
    ctx: object,
    decision: dict,
    journals: tuple[dict, dict],
    retained_pair: tuple[dict, dict],
) -> dict:
    """Collect fresh export/NFS continuity and publish prepared before returning complete."""
    modules, stage, guard = env.modules, env.stage, env.guard
    journal, nfs_journal = journals
    retained, retained_nfs = retained_pair
    with ctx.runtime.mkdir("receive") as attempt:
        attempt.create(
            "started.json", encode({"decision_sha256": digest(decision), "at": ctx.clock()})
        )
        fresh_meta, fresh_nfs = collect_receive_fresh(env, ctx, retained_pair, guard)
        state = {
            "retained": retained,
            "retained_nfs": retained_nfs,
            "fresh_meta": fresh_meta,
            "fresh_nfs": fresh_nfs,
        }
        prepared = build_prepared_export(ctx, modules, stage, decision, state)
        attempt.create("fresh.json", encode(fresh_meta))
        attempt.create("fresh-nfs.json", encode(fresh_nfs))
        guard()
        modules.metadata_v3.fresh(fresh_meta, ctx.clock())
        modules.nfs_probe.fresh(fresh_nfs, ctx.clock())

        def admit() -> float:
            """Admit receipt publication after pending-file sync and ancestry checks."""
            now = ctx.clock()
            modules.authority_v3.deadline(decision, now)
            modules.metadata_v3.fresh(fresh_meta, now)
            modules.nfs_probe.fresh(fresh_nfs, now)
            return now

        admitted = attempt.publish("complete.json", encode(prepared), admit)
        ended = admit()
        receipt = dict(
            prepared,
            contract="ra8ci-1063bk-complete-v1",
            status="EXPORT_PARENT_RECEIVED",
            admission_epoch=admitted,
            ended=ended,
            prepared_sha256=digest(prepared),
        )
        modules.authority_v3.deadline(decision, ctx.clock())
        return {
            "receipt": receipt,
            "intent": retained["intent"],
            "journal": journal,
            "nfs_journal": nfs_journal,
            "decision": decision,
            "fresh": fresh_meta,
            "fresh_nfs": fresh_nfs,
            "prepared": prepared,
        }


def make_receive_guard(
    ctx: object,
    modules: types.SimpleNamespace,
    authority: dict,
    stage: dict,
    retained_bundle: tuple,
) -> object:
    """Bind immutable AP/NFS journals and current receive authority into one guard."""
    (tx, nfs_tx), (raw_tx, raw_nfs), (retained, retained_nfs) = retained_bundle
    retained_state = {
        "intent": retained["intent"],
        "post": retained["post"],
        "commands": retained["commands"],
        "nfs_post": retained_nfs["nfs_post"],
    }

    def guard() -> None:
        """Recheck immutable journals and current separate receive authority."""
        ctx.base_guard()
        tx.validate()
        nfs_tx.validate()
        for name, val in raw_tx.items():
            require(tx.read(name) == val, "journal changed during receive")
        for name, val in raw_nfs.items():
            require(nfs_tx.read(name) == val, "NFS journal changed during receive")
        verify_receive_decision(modules, authority, retained_state, stage, ctx.clock())

    return guard


def verify_export_receipt(
    modules: types.SimpleNamespace,
    export_bundle: dict,
    impact: dict,
    stage: dict,
    current_pair: tuple[dict, dict],
) -> None:
    """Validate a complete export receipt bundle against current export and NFS continuity."""
    current_meta, current_nfs = current_pair
    receipt = export_bundle["receipt"]
    retained = modules.journal_v3.verify_retained(export_bundle["journal"], PHASE, AP_SEAL)
    retained_nfs = verify_retained_nfs(modules, export_bundle["nfs_journal"], retained, impact)
    require(retained["intent"] == export_bundle["intent"], "export receipt intent")
    prepared = dict(receipt)
    for field in ("ended", "admission_epoch", "prepared_sha256"):
        del prepared[field]
    prepared.update(contract="ra8ci-1063bk-prepared-v1", status="RECEIVE_PREPARED")
    require(
        receipt["contract"] == "ra8ci-1063bk-complete-v1"
        and receipt["status"] == "EXPORT_PARENT_RECEIVED"
        and prepared == export_bundle["prepared"]
        and receipt["prepared_sha256"] == digest(prepared)
        and receipt["prepared_epoch"] <= receipt["admission_epoch"] <= receipt["ended"]
        and receipt["fresh_after_sha256"] == digest(export_bundle["fresh"])
        and receipt["fresh_nfs_sha256"] == digest(export_bundle["fresh_nfs"]),
        "export receipt prepared/complete lineage",
    )
    retained_state = {
        "intent": retained["intent"],
        "post": retained["post"],
        "commands": retained["commands"],
        "nfs_post": retained_nfs["nfs_post"],
    }
    for at in (receipt["admission_epoch"], receipt["ended"]):
        verify_receive_decision(modules, export_bundle["decision"], retained_state, stage, at)
    modules.metadata_v3.fresh(export_bundle["fresh"], receipt["ended"])
    modules.nfs_probe.fresh(export_bundle["fresh_nfs"], receipt["ended"])
    modules.metadata_v3.postconditions(retained["before"], current_meta, PHASE)
    modules.metadata_v3.lineage(export_bundle["fresh"], current_meta)
    verify_fresh_nfs_continuity(
        modules, retained_nfs["nfs_before"], export_bundle["fresh_nfs"], current_nfs
    )


if __name__ == "__main__":
    message = "UNAPPLIED guarded export-journal library; no operational CLI."
    raise SystemExit(message)
