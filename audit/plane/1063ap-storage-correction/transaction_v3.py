"""Review-required NAS transaction proposal. No work occurs on import.

There is deliberately no operational CLI. Staging/authority are separate parent
steps after exact-byte independent review. The tests inject an inert adapter;
they never invoke the NAS adapter, SSH, ZFS, middleware or a network service.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Self

if os.name == "posix":
    import fcntl
import subprocess
import time
from collections.abc import Callable

from authority_v3 import apply_gate, deadline, nfs_impact, predecessor, receive_gate
from journal_v3 import expected_names, verify_retained
from metadata_v3 import (
    created_identity,
    desired,
    fresh,
    lineage,
    postconditions,
    preconditions,
    snapshot,
    structural,
)
from plan_v3 import DATASET, HOST_UID, TARGET, plan
from trusted_fs import Directory, digest, encode, require, sha
from verify_package import verify

PRIVATE_DIRECTORY = 0o700
EXCLUSION_ROOT = Path("/var/lib/ra8ci-1063ap-exclusion")


class NasAdapter:
    """Only exact NAS metadata/create operations; no PVE/SSH/service restart."""

    def __init__(self) -> None:
        """Start without a target descriptor; pin it only after creation checks."""
        self.target = None

    def collect(self, guard: Callable[[], None]) -> dict:
        """Check authority around actual bounded metadata acquisition."""
        return snapshot(guard)

    def pin(self, observed: dict) -> None:
        """Retain the newly created directory identity before changing ownership."""
        desired(observed, owned=False)
        self.target = Directory(TARGET, owner=observed["path"]["uid"])
        require(self.target.ids == observed["path"]["chain"], "pinned target identity")

    def execute(
        self, operation: dict, guard: Callable[[], None], admit: Callable[[], float]
    ) -> tuple[int, bytes, bytes]:
        """Dispatch only fixed operations under immediate authority validation."""
        if operation["kind"] == "command":
            guard()
            require(
                operation
                in [
                    p for phase in ("nas-dataset", "nas-export") for p in plan(phase)["operations"]
                ],
                "exact NAS operation",
            )
            admit()
            p = subprocess.run(  # noqa: S603 -- exact fixed plan argv checked above
                operation["argv"],
                capture_output=True,
                timeout=180,
                check=False,
            )
            return p.returncode, p.stdout, p.stderr
        require(
            self.target is not None and operation["path"] == TARGET, "pinned descriptor required"
        )
        self.target.validate()
        guard()
        self.target.validate()
        if operation["kind"] == "fchown":
            require(operation["uid"] == operation["gid"] == HOST_UID, "fixed numeric ownership")
            admit()
            os.fchown(self.target.fd, HOST_UID, HOST_UID)
            self.target.owner = HOST_UID
        else:
            require(
                operation["kind"] == "fchmod" and operation["mode"] == PRIVATE_DIRECTORY,
                "fixed nonrecursive mode",
            )
            admit()
            os.fchmod(self.target.fd, 0o700)
        os.fsync(self.target.fd)
        self.target.validate()
        return 0, b"", b""

    def close(self) -> None:
        """Release only descriptors owned by this object."""
        if self.target is not None:
            self.target.close()


class Context:
    """Pin all package/input ancestry, bytes and a nonblocking exclusive lock."""

    def __init__(
        self,
        package: Path,
        runtime: Path,
        phase: str,
        adapter: NasAdapter | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Acquire protected descriptors and release partial acquisition on failure."""
        self.phase, self.clock = phase, clock
        self.adapter = adapter if adapter is not None else NasAdapter()
        self.package = self.runtime = self.exclusion = None
        self.lockfd = None
        try:
            self.package = Directory(package, private=True)
            self.runtime = Directory(runtime, private=True)
            # All live attempts share one pre-staged, host-wide lock. Fixture
            # adapters use a test-owned sibling; they never create the live path.
            exclusion = EXCLUSION_ROOT if adapter is None else runtime.parent / "exclusion"
            self.exclusion = Directory(exclusion, private=True)

            # An already-existing lock is not an operation retry; a transaction
            # directory, however, is always O_EXCL and can never be replayed.
            self.lockfd = os.open(
                "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=self.exclusion.fd
            )
            self.exclusion.read("lock")
            fcntl.flock(self.lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.seal = verify(self.package.path, self.package)
            self.inputs = {}
        except BaseException:
            self.close()
            raise

    def load(self, names: list[str]) -> list[dict]:
        """Retain exact protected input bytes for every subsequent guard."""
        for name in names:
            self.inputs[name] = self.runtime.read(name)
        return [json.loads(self.inputs[name]) for name in names]

    def base_guard(self) -> None:
        """Recheck package, input bytes, ancestry and the locked inode."""
        self.package.validate()
        self.runtime.validate()
        self.exclusion.validate()
        self.exclusion.read("lock")
        require(verify(self.package.path, self.package) == self.seal, "staged package changed")
        for name, raw in self.inputs.items():
            require(self.runtime.read(name) == raw, "protected decision changed")
        # Check the lock pathname as well as retaining the locked descriptor.
        st = os.stat("lock", dir_fd=self.exclusion.fd, follow_symlinks=False)
        held = os.fstat(self.lockfd)
        require((st.st_dev, st.st_ino) == (held.st_dev, held.st_ino), "lock replaced")

    def collect(self, guard: Callable[[], None]) -> dict:
        """Check authority around actual bounded metadata acquisition."""
        guard()
        value = self.adapter.collect(guard)
        fresh(value, self.clock())
        guard()
        return value

    def close(self) -> None:
        """Release only descriptors owned by this object."""
        self.adapter.close()
        if self.lockfd is not None:
            os.close(self.lockfd)
            self.lockfd = None
        for directory in (self.exclusion, self.runtime, self.package):
            if directory is not None:
                directory.close()

    def __enter__(self) -> Self:
        """Retain descriptors throughout the guarded operation."""
        return self

    def __exit__(self, *args: object) -> None:
        """Release descriptors without deleting any transaction evidence."""
        self.close()


def run_operations(
    ctx: Context,
    tx: Directory,
    guards: tuple[Callable[[], None], Callable[[], float]],
    journal: dict,
    current: dict,
) -> dict | None:
    """Record each exact dispatch and bind its created checkpoint before ownership."""
    phase, intent = ctx.phase, journal["intent.json"]
    guard, admit = guards
    created = None
    for i, operation in enumerate(plan(phase)["operations"]):

        def dispatch_guard(checkpoint: dict | None = created) -> None:
            """Recheck authority and current mounted identity immediately before mutation."""
            guard()
            tx.validate()
            if checkpoint is not None:
                observed = ctx.collect(guard)
                created_identity(current, observed)
                lineage(checkpoint, observed)

        # Record intent under current authority; the adapter performs the one
        # fresh metadata/lineage guard directly at the actual dispatch boundary.
        guard()
        tx.validate()
        started = {
            "index": i,
            "operation_sha256": digest(operation),
            "intent_sha256": digest(intent),
            "at": ctx.clock(),
        }
        tx.create(f"{i}-started.json", encode(started))
        rc, stdout, stderr = ctx.adapter.execute(operation, dispatch_guard, admit)
        returned = {
            "index": i,
            "started_sha256": digest(started),
            "rc": rc,
            "ended": ctx.clock(),
            "stdout_sha256": sha(stdout),
            "stderr_sha256": sha(stderr),
            "stdout_bytes": len(stdout),
            "stderr_bytes": len(stderr),
        }
        tx.create(f"{i}-returned.json", encode(returned))
        journal.update({f"{i}-started.json": started, f"{i}-returned.json": returned})
        require(type(rc) is int and rc == 0, "partial UNKNOWN; preserve without retry/cleanup")
        guard()
        if i == 0 and phase == "nas-dataset":
            created = ctx.collect(guard)
            created_identity(current, created)
            ctx.adapter.pin(created)
            tx.create("created.json", encode(created))
            journal["created.json"] = created
    return created


def apply(ctx: Context) -> dict:
    """Reserve one attempt and preserve UNKNOWN evidence on any partial failure."""
    phase = ctx.phase
    approval, preflight, review = ctx.load(["approval.json", "preflight.json", "review.json"])
    extras = (
        ctx.load(["dataset-predecessor.json", "nfs-impact.json"]) if phase == "nas-export" else []
    )

    def guard() -> None:
        """Recheck exact staged inputs and unexpired apply authority."""
        ctx.base_guard()
        apply_gate(approval, preflight, review, phase, ctx.seal, ctx.clock())
        if extras:
            require(
                digest(extras[0]) == preflight["predecessor_sha256"]
                and digest(extras[1]) == preflight["nfs_impact_sha256"],
                "export evidence bytes",
            )
            nfs_impact(extras[1], preflight["snapshot"], ctx.seal, ctx.clock())
        admit()

    def admit() -> float:
        """Check only clocks after all expensive checks and adjacent to dispatch."""
        now = ctx.clock()
        deadline(approval, now)
        fresh(preflight["snapshot"], now)
        return now

    current = ctx.collect(guard)
    preconditions(current, phase)
    require(structural(current) == structural(preflight["snapshot"]), "fresh preflight mismatch")
    if extras:
        predecessor(extras[0], current, ctx.seal)
        # The proposed collector has no installed NFS/client continuity probe.
        # Never turn accepted hashes alone into an executable shared reload.
        message = (
            "export withheld: installed NFS/client continuity adapter requires separate review"
        )
        raise ValueError(message)
    guard()
    with ctx.runtime.mkdir("transaction") as tx:
        intent = {
            "contract": "ra8ci-1063ap-intent-v4",
            "phase": phase,
            "package_sha256": ctx.seal,
            "plan_sha256": digest(plan(phase)),
            "host_sha256": digest(current["host"]),
            "approval_sha256": digest(approval),
            "preflight_sha256": digest(preflight),
            "review_sha256": digest(review),
            "transaction_id": approval["transaction_id"],
            "started": ctx.clock(),
            "status": "STARTED_UNKNOWN",
        }
        journal = {"intent.json": intent, "before.json": current}
        for name, value in journal.items():
            tx.create(name, encode(value))
        created = run_operations(ctx, tx, (guard, admit), journal, current)
        after = ctx.collect(guard)
        postconditions(current, after, phase, created)
        commands = [
            {"started": journal[f"{i}-started.json"], "returned": journal[f"{i}-returned.json"]}
            for i in range(len(plan(phase)["operations"]))
        ]
        post = {
            "contract": "ra8ci-1063ap-post-v4",
            "phase": phase,
            "status": "POSTCHECK_PASS_RECEIVE_PENDING",
            "intent_sha256": digest(intent),
            "before_sha256": digest(current),
            "after_sha256": digest(after),
            "created_sha256": digest(created) if created is not None else None,
            "commands_sha256": digest(commands),
            "ended": ctx.clock(),
        }
        journal.update({"after.json": after, "postconditions.json": post})
        verify_retained(journal, phase, ctx.seal)
        tx.create("after.json", encode(after))
        guard()
        fresh(after, ctx.clock())
        tx.publish("postconditions.json", encode(post), admit)
        admit()
        return journal


def receive(ctx: Context) -> dict:
    """Consume separate authority once and prove fresh dataset continuity."""
    decision, approval, preflight, review = ctx.load(
        ["receive-review.json", "approval.json", "preflight.json", "review.json"]
    )
    with Directory(ctx.runtime.path / "transaction", private=True) as tx:
        require(
            {p.name for p in tx.path.iterdir()} == expected_names(ctx.phase),
            "partial/extra journal",
        )
        raw = {name: tx.read(name) for name in expected_names(ctx.phase)}
        journal = {name: json.loads(value) for name, value in raw.items()}
        retained = verify_retained(journal, ctx.phase, ctx.seal)
        intent, post = retained["intent"], retained["post"]
        require(
            structural(retained["before"]) == structural(preflight["snapshot"]),
            "original fresh preflight lineage",
        )
        # Original authority is checked at the recorded dispatch times, while
        # the new receive authority is checked against the current clock.
        for at in [intent["started"], post["ended"]] + [
            r[k][t]
            for r in retained["commands"]
            for k, t in [("started", "at"), ("returned", "ended")]
        ]:
            apply_gate(approval, preflight, review, ctx.phase, ctx.seal, at)
        require(
            intent["approval_sha256"] == digest(approval)
            and intent["preflight_sha256"] == digest(preflight)
            and intent["review_sha256"] == digest(review)
            and intent["transaction_id"] == approval["transaction_id"],
            "original authority lineage",
        )

        def guard() -> None:
            """Recheck immutable journal inputs and current separate receive authority."""
            ctx.base_guard()
            tx.validate()
            for name, value in raw.items():
                require(tx.read(name) == value, "journal changed during receive")
            receive_gate(decision, intent, post, retained["commands"], ctx.seal, ctx.clock())
            deadline(decision, ctx.clock())

        guard()
        # A failed receive leaves an exclusive durable attempt, never reusable.
        with ctx.runtime.mkdir("receive") as attempt:
            attempt.create(
                "started.json", encode({"decision_sha256": digest(decision), "at": ctx.clock()})
            )
            current = ctx.collect(guard)
            postconditions(retained["before"], current, ctx.phase, retained["created"])
            lineage(retained["after"], current)
            require(
                structural(current) == structural(retained["after"]), "receive structural drift"
            )
            prepared = {
                "contract": "ra8ci-1063ap-prepared-v4",
                "phase": ctx.phase,
                "status": "RECEIVE_PREPARED",
                "package_sha256": ctx.seal,
                "plan_sha256": digest(plan(ctx.phase)),
                "host_sha256": digest(current["host"]),
                "intent_sha256": digest(intent),
                "post_sha256": digest(post),
                "commands_sha256": digest(retained["commands"]),
                "receive_decision_sha256": digest(decision),
                "fresh_after_sha256": digest(current),
                "target_guid": current["datasets"][DATASET]["guid"]["value"],
                "prepared_epoch": ctx.clock(),
                "transaction_id": intent["transaction_id"],
            }
            attempt.create("fresh.json", encode(current))
            guard()
            fresh(current, ctx.clock())

            def admit() -> float:
                """Admit receipt publication after pending-file sync and ancestry checks."""
                now = ctx.clock()
                deadline(decision, now)
                fresh(current, now)
                return now

            admitted = attempt.publish("complete.json", encode(prepared), admit)
            # Persistent JSON is prepared evidence. Only a successful publish,
            # directory fsync and final admission may return an accepted bundle
            # for the parent's separate protected handoff.
            ended = admit()
            receipt = dict(
                prepared,
                contract="ra8ci-1063ap-complete-v4",
                status="PARENT_RECEIVED",
                admission_epoch=admitted,
                ended=ended,
                prepared_sha256=digest(prepared),
            )
            deadline(decision, ctx.clock())
            return {
                "receipt": receipt,
                "intent": intent,
                "journal": journal,
                "decision": decision,
                "fresh": current,
                "prepared": prepared,
            }


if __name__ == "__main__":
    message = (
        "UNAPPLIED proposal: no operational CLI. Exact-package review and parent staging required."
    )
    raise SystemExit(message)
