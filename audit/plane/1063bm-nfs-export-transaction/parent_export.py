"""One-shot parent wrapper for the reviewed TrueNAS backup NFS export only.

Stage verifies exact public payloads (1063ap, 1063ar, 1063bg, 1063bh, 1063bi,
1063bj) and binds the existing root-private dataset predecessor handoff before
in-memory import. Subsequent phases use that new root-private tree, bounded
snapshot-catalog qualification, read-only NFS/client continuity evidence,
separate retained decisions and exclusive markers. No dataset creation, service
restart, PVE, guest, credential, state, rollback, retry or cleanup path exists.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys
import time
import types
from pathlib import Path

import export_journal as ej

BASE = Path("/var/lib")
PREFIX = "ra8ci-1063bm-"
DATASET_PREFIX = "ra8ci-1063as-"
AP_SEAL = ej.AP_SEAL
AR_SEAL = ej.AR_SEAL
BG_SEAL = ej.BG_SEAL
BH_SEAL = ej.BH_SEAL
BI_SEAL = ej.BI_SEAL
BJ_SEAL = ej.BJ_SEAL
PUBLIC = "ra8ci-1063bm-response-v1"
PHASE = ej.PHASE
MAX_INPUT = 5 * 1024 * 1024
PRIVATE_DIRECTORY = 0o700
PRIVATE_FILE = 0o600
HASH_LENGTH = 64
CHILD_ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
}
FORBIDDEN_ENVIRONMENT = {
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
}
AP_MODULES = (
    "trusted_fs",
    "plan_v3",
    "metadata_v3",
    "journal_v3",
    "authority_v3",
    "verify_package",
    "transaction_v3",
)
require = ej.require
sha = ej.sha
encode = ej.encode
digest = ej.digest


def hex_id(value: object, length: int = 32, label: str = "identifier") -> str:
    """Allow only a fixed-length lowercase hexadecimal identifier."""
    require(type(value) is str and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None, label)
    return value


def namespace(value: str) -> Path:
    """Resolve a fresh export namespace under the fixed host root."""
    return BASE / (PREFIX + hex_id(value, 32, "namespace identifier"))


def dataset_namespace(value: str) -> Path:
    """Resolve the existing received dataset namespace under the fixed host root."""
    return BASE / (DATASET_PREFIX + hex_id(value, 32, "dataset namespace identifier"))


def verified_payload(encoded: dict, seal: str) -> dict[str, bytes]:
    """Verify complete flat payload membership before executing any package source."""
    require(type(encoded) is dict and bool(encoded), "payload map")
    files = {}
    for name, value in encoded.items():
        require(
            type(name) is str
            and re.fullmatch(r"[A-Za-z0-9_.-]+", name) is not None
            and name not in (".", ".."),
            "flat payload name",
        )
        files[name] = base64.b64decode(value, validate=True)
    raw = files["SHA256SUMS.json"]
    require(
        sha(raw) == seal and files["MANIFEST.sha256"].decode().strip() == seal, "exact payload seal"
    )
    manifest = json.loads(raw)
    require(
        set(files) == set(manifest) | {"SHA256SUMS.json", "MANIFEST.sha256"},
        "exact payload membership",
    )
    require(all(sha(files[name]) == want for name, want in manifest.items()), "payload bytes")
    return files


def load_modules(
    ap_files: dict[str, bytes], bi_files: dict[str, bytes], bg_files: dict[str, bytes], root: Path
) -> types.SimpleNamespace:
    """Import only hash-verified stdlib-only package modules in dependency order."""
    loaded = {}
    specs = [(name, "ap", ap_files) for name in AP_MODULES] + [
        ("continuity_bridge", "bi", bi_files),
        ("nfs_probe", "bg", bg_files),
    ]
    for name, folder, files in specs:
        module = types.ModuleType(name)
        module.__file__ = str(root / folder / (name + ".py"))
        sys.modules[name] = module
        exec(compile(files[name + ".py"], module.__file__, "exec"), module.__dict__)  # noqa: S102 -- exact accepted manifest verified before import
        loaded[name] = module
    return types.SimpleNamespace(**loaded)


def protect_directory(path: Path) -> None:
    """Reject symlinked or writable ancestry before bootstrap source reads."""
    require(os.name == "posix" and os.geteuid() == 0, "Linux root required")
    for parent in [path, *path.parents]:
        st = parent.lstat()
        require(
            stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "protected bootstrap ancestry",
        )
    require(stat.S_IMODE(path.lstat().st_mode) == PRIVATE_DIRECTORY, "private bootstrap root")


def read_private(path: Path) -> bytes:
    """Read a pinned root-private single-link regular file without following links."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(
            stat.S_ISREG(before.st_mode)
            and before.st_uid == 0
            and before.st_nlink == 1
            and stat.S_IMODE(before.st_mode) == PRIVATE_FILE,
            "protected bootstrap input",
        )
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read()
        after = os.fstat(fd)
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "bootstrap file changed while reading",
        )
        return raw
    finally:
        os.close(fd)


def disk_payload(path: Path, seal: str) -> dict[str, bytes]:
    """Bind a staged package directory before importing its protected source."""
    protect_directory(path)
    encoded = {p.name: base64.b64encode(read_private(p)).decode() for p in path.iterdir()}
    return verified_payload(encoded, seal)


def boot_identity() -> str:
    """Bind phases to the same NAS boot without publishing its raw identity."""
    return sha(Path("/proc/sys/kernel/random/boot_id").read_bytes())


def clean_environment() -> None:
    """Refuse startup injection and give metadata subprocesses a fixed environment."""
    require(
        not any(os.environ.get(name) for name in FORBIDDEN_ENVIRONMENT),
        "ambient startup environment refused",
    )
    os.environ.clear()
    os.environ.update(CHILD_ENVIRONMENT)


def execution_identity() -> dict:
    """Bind the running interpreter, loaded libc and isolation flags across phases."""
    require(
        sys.flags.isolated == 1
        and sys.flags.ignore_environment == 1
        and sys.flags.no_user_site == 1
        and sys.dont_write_bytecode,
        "isolated bytecode-free interpreter required",
    )
    paths = {
        line.split(None, 5)[-1].strip()
        for line in Path("/proc/self/maps").read_text().splitlines()
        if "libc.so.6" in line
    }
    require(len(paths) == 1, "one loaded libc identity")
    libc = next(iter(paths))
    require(libc.startswith("/") and not libc.endswith(" (deleted)"), "stable loaded libc path")
    return {
        "python_sha256": sha(Path("/proc/self/exe").read_bytes()),
        "libc_sha256": sha(Path(libc).read_bytes()),
        "python_version": list(sys.version_info[:3]),
        "isolated": sys.flags.isolated,
        "ignore_environment": sys.flags.ignore_environment,
        "no_user_site": sys.flags.no_user_site,
        "bytecode_disabled": sys.dont_write_bytecode,
        "child_environment_sha256": digest(dict(os.environ)),
    }


def observe_meta(modules: types.SimpleNamespace, guard: object) -> dict:
    """Collect public NAS metadata; isolated fixtures replace only this boundary."""
    return modules.metadata_v3.snapshot(guard)


def observe_nfs(modules: types.SimpleNamespace, metadata: dict, guard: object) -> dict:
    """Collect read-only NFS/client state; isolated fixtures replace only this boundary."""
    return modules.nfs_probe.observe(metadata, guard)


def context(modules: types.SimpleNamespace, root: Path) -> object:
    """Use the default NAS adapter and host-wide lock; expose no fixture CLI option."""
    return modules.transaction_v3.Context(root / "ap", root / "runtime", PHASE)


def read_predecessor_handoff(
    ds_ns: str, expected_handoff: str, expected_host: str, expected_boot: str
) -> tuple[bytes, dict]:
    """Read and bind the existing root-private dataset handoff without modifying it."""
    ds_root = dataset_namespace(ds_ns)
    protect_directory(ds_root)
    protect_directory(ds_root / "runtime")
    ds_stage = json.loads(read_private(ds_root / "stage.json"))
    require(
        ds_stage["contract"] == "ra8ci-1063as-stage-v1"
        and ds_stage["namespace"] == ds_ns
        and ds_stage["package_sha256"] == AP_SEAL
        and ds_stage["review_sha256"] == AR_SEAL
        and ds_stage["host_sha256"] == expected_host
        and ds_stage["boot_sha256"] == expected_boot,
        "dataset stage lineage mismatch",
    )
    raw = read_private(ds_root / "runtime" / "dataset-predecessor.json")
    require(sha(raw) == hex_id(expected_handoff, HASH_LENGTH, "handoff digest"), "handoff bytes")
    bundle = json.loads(raw)
    require(encode(bundle) == raw, "canonical predecessor handoff encoding")
    return raw, bundle


def public(stage: dict, mode: str, status: str, details: dict) -> dict:
    """Return only parent scope bindings and sanitized result fields."""
    return dict(
        details,
        contract=PUBLIC,
        mode=mode,
        status=status,
        namespace=stage["namespace"],
        dataset_namespace=stage["dataset_namespace"],
        package_sha256=AP_SEAL,
        continuity_sha256=BI_SEAL,
        probe_sha256=BG_SEAL,
        parent_sha256=stage["parent_sha256"],
        journal_sha256=stage["journal_sha256"],
        host_sha256=stage["host_sha256"],
        boot_sha256=stage["boot_sha256"],
        execution_sha256=stage["execution_sha256"],
        remote_epoch=time.time(),
    )


def finished(
    modules: types.SimpleNamespace,
    response: dict,
    observations: tuple[dict, dict],
    authorities: tuple[dict, ...] = (),
) -> dict:
    """Admit public success only after hashing, file I/O and context closure."""
    snapshot, nfs_obs = observations
    now = time.time()
    for item in authorities:
        modules.authority_v3.deadline(item, now)
    modules.metadata_v3.fresh(snapshot, now)
    modules.nfs_probe.fresh(nfs_obs, now)
    response["remote_epoch"] = now
    return response


def write_files(directory: object, files: dict[str, bytes]) -> None:
    """Stage exact bytes using the accepted exclusive/fsynced file primitive."""
    for name, raw in files.items():
        directory.create(name, raw)


def filesystem_probe(modules: types.SimpleNamespace, target: object, snapshot: dict) -> dict:
    """Prove installed no-replace publication on files owned by this new namespace."""
    original, collision = b"private-filesystem-probe\n", b"expected-collision\n"

    def admit() -> float:
        """Require the staging observation to remain fresh at each probe publication."""
        now = time.time()
        modules.metadata_v3.fresh(snapshot, now)
        return now

    with target.mkdir("filesystem-probe") as probe_dir:
        admitted = probe_dir.publish("published.json", original, admit)
        require(probe_dir.read("published.json") == original, "installed publication readback")
        try:
            probe_dir.publish("published.json", collision, admit)
        except FileExistsError:
            pass  # Planned collision is a negative control, never a recovery retry.
        else:
            message = "installed publication overwrote an existing file"
            raise ValueError(message)
        require(
            probe_dir.read("published.json") == original
            and probe_dir.read("published.json.pending") == collision,
            "installed no-replace proof",
        )
        result = {
            "contract": "ra8ci-1063bm-filesystem-v1",
            "status": "PRIVATE_PROBE_PASS",
            "published_sha256": sha(original),
            "pending_sha256": sha(collision),
            "admitted_epoch": admitted,
        }
        probe_dir.create("result.json", encode(result))
        return result


def verify_stage_inputs(packet: dict, root: Path) -> tuple[dict, dict, types.SimpleNamespace]:
    """Verify all six sealed dependency/review payloads before touching host state."""
    wanted = {
        "mode",
        "namespace",
        "dataset_namespace",
        "ap_files",
        "ar_files",
        "bg_files",
        "bh_files",
        "bi_files",
        "bj_files",
        "host_sha256",
        "handoff_sha256",
    }
    require(set(packet) == wanted, "stage fields")
    require(packet["namespace"] != packet["dataset_namespace"], "distinct export namespace")
    seals = (
        ("ap", "ap_files", AP_SEAL),
        ("ar", "ar_files", AR_SEAL),
        ("bg", "bg_files", BG_SEAL),
        ("bh", "bh_files", BH_SEAL),
        ("bi", "bi_files", BI_SEAL),
        ("bj", "bj_files", BJ_SEAL),
    )
    payloads = {key: verified_payload(packet[field], seal) for key, field, seal in seals}
    review = ej.derived_review(payloads["ar"], payloads["bh"], payloads["bj"])
    modules = load_modules(payloads["ap"], payloads["bi"], payloads["bg"], root)
    return payloads, review, modules


def persist_stage_tree(
    modules: types.SimpleNamespace, root: Path, payloads: dict, artifacts: dict, stage: dict
) -> dict:
    """Exclusively materialize the private export namespace and verify lock ancestry."""
    with modules.trusted_fs.Directory(BASE) as base:
        with base.mkdir(root.name) as target:
            for folder, files in payloads.items():
                with target.mkdir(folder) as pkg_dir:
                    write_files(pkg_dir, files)
                    if folder == "ap":
                        modules.verify_package.verify(pkg_dir.path, pkg_dir)
            with target.mkdir("runtime") as runtime:
                runtime.create("review.json", encode(artifacts["review"]))
                runtime.create("dataset-predecessor.json", artifacts["handoff_raw"])
            target.create("parent_export.py", artifacts["source"])
            target.create("export_journal.py", artifacts["journal_source"])
            target.create("stage-observation.json", encode(artifacts["snapshot"]))
            target.create("stage-continuity.json", encode(artifacts["qualification"]))
            target.create("stage-nfs.json", encode(artifacts["nfs_obs"]))
            target.create("execution-identity.json", encode(artifacts["execution"]))
            probe = filesystem_probe(modules, target, artifacts["snapshot"])
            stage["filesystem_probe_sha256"] = digest(probe)
            target.create("stage.json", encode(stage))
        exclusion = BASE / "ra8ci-1063ap-exclusion"
        if not os.path.lexists(exclusion):
            with base.mkdir(exclusion.name):
                pass
        with modules.trusted_fs.Directory(exclusion, private=True):
            pass
    return probe


def stage_packet(packet: dict, source: bytes, journal_source: bytes) -> dict:
    """Stage one new export namespace after exact source, handoff, continuity and NFS checks."""
    root = namespace(packet["namespace"])
    execution = execution_identity()
    payloads, review, modules = verify_stage_inputs(packet, root)
    require(not os.path.lexists(root), "namespace already exists; no retry")
    boot = boot_identity()
    handoff_raw, bundle = read_predecessor_handoff(
        packet["dataset_namespace"], packet["handoff_sha256"], packet["host_sha256"], boot
    )
    snapshot = observe_meta(modules, lambda: None)
    modules.metadata_v3.preconditions(snapshot, PHASE)
    require(digest(snapshot["host"]) == packet["host_sha256"], "stage host identity")
    qualification = modules.continuity_bridge.qualify(modules, bundle, snapshot)
    nfs_obs = observe_nfs(modules, snapshot, lambda: None)
    stage = {
        "contract": "ra8ci-1063bm-stage-v1",
        "namespace": packet["namespace"],
        "dataset_namespace": packet["dataset_namespace"],
        "handoff_sha256": sha(handoff_raw),
        "package_sha256": AP_SEAL,
        "ar_sha256": AR_SEAL,
        "bg_sha256": BG_SEAL,
        "bh_sha256": BH_SEAL,
        "bi_sha256": BI_SEAL,
        "bj_sha256": BJ_SEAL,
        "parent_sha256": sha(source),
        "journal_sha256": sha(journal_source),
        "host_sha256": packet["host_sha256"],
        "boot_sha256": boot,
        "execution_sha256": digest(execution),
        "created": time.time(),
    }
    artifacts = {
        "review": review,
        "handoff_raw": handoff_raw,
        "source": source,
        "journal_source": journal_source,
        "snapshot": snapshot,
        "qualification": qualification,
        "nfs_obs": nfs_obs,
        "execution": execution,
    }
    probe = persist_stage_tree(modules, root, payloads, artifacts, stage)
    details = {
        "filesystem_probe_sha256": digest(probe),
        "handoff_sha256": sha(handoff_raw),
        "qualification_sha256": digest(qualification),
        "nfs_stage_sha256": digest(nfs_obs),
    }
    return finished(
        modules,
        public(stage, "stage", "STAGED_NO_OPERATION_AUTHORITY", details),
        (snapshot, nfs_obs),
    )


def load_namespace(
    packet: dict, source: bytes, journal_source: bytes
) -> tuple[Path, types.SimpleNamespace, dict, dict]:
    """Verify staged parent/journal sources, six payloads, boot and predecessor handoff."""
    root = namespace(packet["namespace"])
    protect_directory(root)
    stage = json.loads(read_private(root / "stage.json"))
    boot = boot_identity()
    seals = {
        "ap": AP_SEAL,
        "ar": AR_SEAL,
        "bg": BG_SEAL,
        "bh": BH_SEAL,
        "bi": BI_SEAL,
        "bj": BJ_SEAL,
    }
    require(
        stage["contract"] == "ra8ci-1063bm-stage-v1"
        and stage["namespace"] == packet["namespace"]
        and stage["package_sha256"] == AP_SEAL
        and all(stage[f"{k}_sha256"] == v for k, v in seals.items() if k != "ap")
        and stage["boot_sha256"] == boot
        and stage["execution_sha256"] == digest(execution_identity())
        and stage["parent_sha256"] == sha(source) == sha(read_private(root / "parent_export.py"))
        and stage["journal_sha256"]
        == sha(journal_source)
        == sha(read_private(root / "export_journal.py")),
        "staged parent/journal/host/boot identity",
    )
    protect_directory(root / "filesystem-probe")
    require(
        digest(json.loads(read_private(root / "filesystem-probe" / "result.json")))
        == stage["filesystem_probe_sha256"],
        "retained filesystem probe",
    )
    payloads = {name: disk_payload(root / name, seal) for name, seal in seals.items()}
    modules = load_modules(payloads["ap"], payloads["bi"], payloads["bg"], root)
    handoff_raw, bundle = read_predecessor_handoff(
        stage["dataset_namespace"], stage["handoff_sha256"], stage["host_sha256"], boot
    )
    with modules.trusted_fs.Directory(root / "runtime", private=True) as runtime:
        require(
            json.loads(runtime.read("review.json"))
            == ej.derived_review(payloads["ar"], payloads["bh"], payloads["bj"])
            and runtime.read("dataset-predecessor.json") == handoff_raw,
            "retained exact review or predecessor handoff",
        )
    return root, modules, stage, bundle


def preflight(root: Path, modules: types.SimpleNamespace, stage: dict, bundle: dict) -> dict:
    """Collect fresh metadata, snapshot-catalog continuity and NFS probe without authority."""
    with context(modules, root) as ctx:
        ctx.runtime.create("preflight-started.json", encode({"at": time.time()}))
        snapshot = observe_meta(modules, ctx.base_guard)
        modules.metadata_v3.fresh(snapshot, time.time())
        modules.metadata_v3.preconditions(snapshot, PHASE)
        require(digest(snapshot["host"]) == stage["host_sha256"], "fresh host identity")
        qualification = modules.continuity_bridge.qualify(modules, bundle, snapshot)
        nfs_before = observe_nfs(modules, snapshot, ctx.base_guard)
        digests = ej.evidence_digests(snapshot, nfs_before)
        value = {
            "contract": "ra8ci-1063bm-preflight-v1",
            "phase": PHASE,
            "snapshot": snapshot,
            "qualification": qualification,
            "nfs_before": nfs_before,
            "predecessor_sha256": stage["handoff_sha256"],
            "evidence_digests": digests,
        }
        ctx.runtime.create("preflight.json", encode(value))
        review_sha256 = digest(json.loads(ctx.runtime.read("review.json")))
    details = dict(
        digests,
        preflight_sha256=digest(value),
        qualification_sha256=digest(qualification),
        nfs_before_sha256=digest(nfs_before),
        review_sha256=review_sha256,
        plan_sha256=digest(modules.plan_v3.plan(PHASE)),
        predecessor_sha256=stage["handoff_sha256"],
        continuity_classification=qualification["classification"],
        snapshot_added_count=qualification["snapshot_added_count"],
        snapshot_removed_count=qualification["snapshot_removed_count"],
        snapshot_replaced_count=qualification["snapshot_replaced_count"],
        clock_parent_count=qualification["clock_parent_count"],
        active_export_count=len(nfs_before["exports"]),
        client_count=len(nfs_before["clients"]),
        worker_count=len(nfs_before["workers"]),
        available_bytes=snapshot["available"],
        snapshot_end_epoch=snapshot["end"],
        nfs_before_end_epoch=nfs_before["end"],
    )
    return finished(
        modules,
        public(stage, "preflight", "PREFLIGHT_PASS_NO_EXECUTION_AUTHORITY", details),
        (snapshot, nfs_before),
    )


def apply(
    root: Path,
    modules: types.SimpleNamespace,
    stage: dict,
    bundle: dict,
    decisions: tuple[dict, dict],
) -> dict:
    """Execute one guarded sharing.nfs.create reload attempt under fresh dual authority."""
    authority, impact = decisions
    env = types.SimpleNamespace(modules=modules, observe_meta=observe_meta, observe_nfs=observe_nfs)
    with context(modules, root) as ctx:
        preflight_rec, review = ctx.load(["preflight.json", "review.json"])
        ctx.load(["dataset-predecessor.json"])
        state = {"preflight": preflight_rec, "review": review, "stage": stage}
        ej.verify_apply_decision(modules, decisions, state, ctx.clock())
        ctx.runtime.create(
            "apply-started.json",
            encode({"authority_sha256": digest(authority), "nfs_impact_sha256": digest(impact)}),
        )
        ctx.runtime.create("approval.json", encode(authority))
        ctx.runtime.create("nfs-impact.json", encode(impact))
        ctx.load(["approval.json", "nfs-impact.json"])
        guards = ej.make_apply_guards(ctx, modules, decisions, state)
        state["baseline"] = ej.collect_apply_baseline(env, ctx, bundle, preflight_rec, guards[0])
        after, nfs_after, checked, nfs_post = ej.run_apply_transaction(
            env, ctx, decisions, state, guards
        )
        new_id = next(iter(set(after["exports"]) - set(state["baseline"][0]["exports"])))
        result = {
            "intent_sha256": digest(checked["intent"]),
            "post_sha256": digest(checked["post"]),
            "commands_sha256": digest(checked["commands"]),
            "nfs_post_sha256": digest(nfs_post),
            "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
            "target_export_sha256": digest(after["exports"][new_id]),
            "active_export_count": len(nfs_after["exports"]),
            "client_count": len(nfs_after["clients"]),
        }
        ctx.runtime.create("apply-result.json", encode(result))
    return finished(
        modules,
        public(stage, "apply", "POSTCHECK_PASS_RECEIVE_PENDING", result),
        (after, nfs_after),
        decisions,
    )


def run_guarded_receive(
    ctx: object,
    modules: types.SimpleNamespace,
    root: Path,
    stage: dict,
    auth_tuple: tuple,
) -> dict:
    """Validate retained journals and execute the one-shot receive attempt."""
    authority, approval, impact, preflight_rec, review = auth_tuple
    raw_pair, journals, retained, retained_nfs, tx, nfs_tx = ej.load_retained_export(
        modules, root, stage, (approval, impact, preflight_rec, review)
    )
    try:
        guard = ej.make_receive_guard(
            ctx, modules, authority, stage, ((tx, nfs_tx), raw_pair, (retained, retained_nfs))
        )
        guard()
        env = types.SimpleNamespace(
            modules=modules,
            stage=stage,
            guard=guard,
            observe_meta=observe_meta,
            observe_nfs=observe_nfs,
        )
        return ej.execute_receive_attempt(env, ctx, authority, journals, (retained, retained_nfs))
    finally:
        nfs_tx.close()
        tx.close()


def receive(root: Path, modules: types.SimpleNamespace, stage: dict, authority: dict) -> dict:
    """Consume separate receive authority once and capture only a normal export bundle."""
    with context(modules, root) as ctx:
        apply_res, approval, impact, preflight_rec, review = ctx.load(
            [
                "apply-result.json",
                "approval.json",
                "nfs-impact.json",
                "preflight.json",
                "review.json",
            ]
        )
        ctx.load(["dataset-predecessor.json"])
        for key in ("intent_sha256", "post_sha256", "commands_sha256", "nfs_post_sha256"):
            require(authority[key] == apply_res[key], "parent apply binding")
        modules.authority_v3.deadline(authority, ctx.clock())
        ctx.runtime.create("receive-started.json", encode({"authority_sha256": digest(authority)}))
        ctx.runtime.create("receive-review.json", encode(authority))
        ctx.load(["receive-review.json"])
        out_bundle = run_guarded_receive(
            ctx, modules, root, stage, (authority, approval, impact, preflight_rec, review)
        )
        modules.authority_v3.deadline(authority, ctx.clock())
        raw = encode(out_bundle)
        ctx.runtime.create("export-receipt.json", raw)
        read_back = ctx.runtime.read("export-receipt.json")
        require(read_back == raw, "protected export handoff bytes")
        ej.verify_export_receipt(
            modules,
            json.loads(read_back),
            impact,
            stage,
            (out_bundle["fresh"], out_bundle["fresh_nfs"]),
        )
        modules.authority_v3.deadline(authority, ctx.clock())
    rec = out_bundle["receipt"]
    details = {
        "handoff_sha256": sha(raw),
        "receipt_sha256": digest(rec),
        "intent_sha256": rec["intent_sha256"],
        "post_sha256": rec["post_sha256"],
        "nfs_post_sha256": rec["nfs_post_sha256"],
        "target_guid": rec["target_guid"],
        "target_export_sha256": rec["target_export_sha256"],
        "active_export_count": len(out_bundle["fresh_nfs"]["exports"]),
        "client_count": len(out_bundle["fresh_nfs"]["clients"]),
    }
    return finished(
        modules,
        public(stage, "receive", "EXPORT_PARENT_RECEIVED", details),
        (out_bundle["fresh"], out_bundle["fresh_nfs"]),
        (authority,),
    )


def run(packet: dict, source: bytes, journal_source: bytes) -> dict:
    """Expose only four explicitly scoped export modes; no automatic apply or retry."""
    require(
        type(packet) is dict and packet.get("mode") in {"stage", "preflight", "apply", "receive"},
        "parent mode",
    )
    namespace(packet["namespace"])
    clean_environment()
    if packet["mode"] == "stage":
        return stage_packet(packet, source, journal_source)
    if packet["mode"] == "preflight":
        wanted = {"mode", "namespace"}
    elif packet["mode"] == "apply":
        wanted = {"mode", "namespace", "authority", "nfs_impact"}
    else:
        wanted = {"mode", "namespace", "authority"}
    require(set(packet) == wanted, "parent phase fields")
    root, modules, stage, bundle = load_namespace(packet, source, journal_source)
    if packet["mode"] == "preflight":
        return preflight(root, modules, stage, bundle)
    if packet["mode"] == "apply":
        return apply(root, modules, stage, bundle, (packet["authority"], packet["nfs_impact"]))
    return receive(root, modules, stage, packet["authority"])


def main() -> int:
    """Emit only typed outcomes; suppress private exception diagnostics at this boundary."""
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        require(len(raw) <= MAX_INPUT, "parent packet size")
        here = Path(__file__).resolve()
        result = run(
            json.loads(raw),
            here.read_bytes(),
            (here.parent / "export_journal.py").read_bytes(),
        )
    except Exception as error:  # noqa: BLE001 -- protocol boundary preserves UNKNOWN without private output
        print(
            json.dumps(
                {
                    "contract": PUBLIC,
                    "status": "UNKNOWN_NO_RETRY",
                    "error_class": type(error).__name__,
                }
            ),
            flush=True,
        )
        return 2
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
