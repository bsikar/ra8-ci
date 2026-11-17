"""One-shot parent wrapper for the accepted NAS dataset runtime only.

Stage verifies exact public payloads before in-memory import. Subsequent phases
use that root-private tree, separate retained decisions and exclusive markers.
No export, service, PVE, guest, credential, state or cleanup operation is exposed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import sys
import time
import types
from pathlib import Path

BASE = Path("/var/lib")
PREFIX = "ra8ci-1063as-"
PACKAGE_SEAL = "ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80"
REVIEW_SEAL = "75df31c2de990c9b240a7e42872aba67bcdfc6dd25ccb0d6bfbda2852281531a"
PUBLIC = "ra8ci-1063as-response-v1"
PHASE = "nas-dataset"
MAX_INPUT = 5 * 1024 * 1024
PRIVATE_DIRECTORY = 0o700
PRIVATE_FILE = 0o600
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
MODULES = (
    "trusted_fs",
    "plan_v3",
    "metadata_v3",
    "journal_v3",
    "authority_v3",
    "verify_package",
    "transaction_v3",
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


def namespace(value: str) -> Path:
    """Allow only a fresh hexadecimal identifier under the fixed host root."""
    require(
        type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) is not None,
        "namespace identifier",
    )
    return BASE / (PREFIX + value)


def verified_payload(encoded: dict, seal: str) -> dict[str, bytes]:
    """Verify complete flat payload membership before executing any package source."""
    require(type(encoded) is dict and encoded, "payload map")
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


def load_modules(files: dict[str, bytes], package: Path) -> types.SimpleNamespace:
    """Import only hash-verified stdlib-only package modules in dependency order."""
    loaded = {}
    for name in MODULES:
        module = types.ModuleType(name)
        module.__file__ = str(package / (name + ".py"))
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
    """Bind the staged package before importing its protected active source."""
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


def observe(modules: types.SimpleNamespace, guard: object) -> dict:
    """Use the accepted read-only collector; fixture tests replace this boundary."""
    return modules.metadata_v3.snapshot(guard)


def context(modules: types.SimpleNamespace, root: Path) -> object:
    """Use the default NAS adapter and host-wide lock; expose no fixture CLI option."""
    return modules.transaction_v3.Context(root / "package", root / "runtime", PHASE)


def derived_review(files: dict[str, bytes]) -> dict:
    """Derive dataset-only acceptance from the exact independent review artifact."""
    verdict = json.loads(files["verdict.json"])
    require(
        verdict["package_sha256"] == PACKAGE_SEAL
        and verdict["verdicts"]
        == {"dataset": "ACCEPT", "export": "WITHHELD", "topology": "DESIGN_ONLY"}
        and verdict["live_authority"] is False
        and verdict["parent_wrapper_accepted"] is False,
        "bounded independent dataset review",
    )
    return {
        "contract": "ra8ci-1063ap-independent-review-v4",
        "package_sha256": PACKAGE_SEAL,
        "reviewer": "storage_installed_review:" + REVIEW_SEAL,
        "verdicts": {"nas-dataset": "ACCEPT", "nas-export": "WITHHELD", "topology": "DESIGN_ONLY"},
    }


def public(stage: dict, mode: str, status: str, details: dict) -> dict:
    """Return only parent scope bindings and sanitized result fields."""
    return dict(
        details,
        contract=PUBLIC,
        mode=mode,
        status=status,
        namespace=stage["namespace"],
        package_sha256=PACKAGE_SEAL,
        parent_sha256=stage["parent_sha256"],
        host_sha256=stage["host_sha256"],
        boot_sha256=stage["boot_sha256"],
        execution_sha256=stage["execution_sha256"],
        remote_epoch=time.time(),
    )


def finished(
    modules: types.SimpleNamespace, response: dict, snapshot: dict, authority: dict | None = None
) -> dict:
    """Admit a public success only after hashing, file I/O and context closure."""
    now = time.time()
    if authority is not None:
        modules.authority_v3.deadline(authority, now)
    modules.metadata_v3.fresh(snapshot, now)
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

    with target.mkdir("filesystem-probe") as probe:
        admitted = probe.publish("published.json", original, admit)
        require(probe.read("published.json") == original, "installed publication readback")
        try:
            probe.publish("published.json", collision, admit)
        except FileExistsError:
            pass  # The one planned collision is a negative control, never a recovery retry.
        else:
            message = "installed publication overwrote an existing file"
            raise ValueError(message)
        require(
            probe.read("published.json") == original
            and probe.read("published.json.pending") == collision,
            "installed no-replace proof",
        )
        result = {
            "contract": "ra8ci-1063as-filesystem-v1",
            "status": "PRIVATE_PROBE_PASS",
            "published_sha256": sha(original),
            "pending_sha256": sha(collision),
            "admitted_epoch": admitted,
        }
        probe.create("result.json", encode(result))
        return result


def stage_packet(packet: dict, source: bytes) -> dict:
    """Stage one new private namespace after exact source/review/host checks."""
    require(
        set(packet) == {"mode", "namespace", "files", "review_files", "host_sha256"}, "stage fields"
    )
    root = namespace(packet["namespace"])
    execution = execution_identity()
    files = verified_payload(packet["files"], PACKAGE_SEAL)
    review_files = verified_payload(packet["review_files"], REVIEW_SEAL)
    review = derived_review(review_files)
    modules = load_modules(files, root / "package")
    require(not os.path.lexists(root), "namespace already exists; no retry")
    snapshot = observe(modules, lambda: None)
    modules.metadata_v3.preconditions(snapshot, PHASE)
    require(digest(snapshot["host"]) == packet["host_sha256"], "stage host identity")
    stage = {
        "contract": "ra8ci-1063as-stage-v1",
        "namespace": packet["namespace"],
        "package_sha256": PACKAGE_SEAL,
        "review_sha256": REVIEW_SEAL,
        "parent_sha256": sha(source),
        "host_sha256": packet["host_sha256"],
        "boot_sha256": boot_identity(),
        "execution_sha256": digest(execution),
        "created": time.time(),
    }
    with modules.trusted_fs.Directory(BASE) as base:
        with base.mkdir(root.name) as target:
            with target.mkdir("package") as package:
                write_files(package, files)
                modules.verify_package.verify(package.path, package)
            with target.mkdir("review") as retained:
                write_files(retained, review_files)
            with target.mkdir("runtime") as runtime:
                runtime.create("review.json", encode(review))
            target.create("parent_dataset.py", source)
            target.create("stage-observation.json", encode(snapshot))
            target.create("execution-identity.json", encode(execution))
            probe = filesystem_probe(modules, target, snapshot)
            stage["filesystem_probe_sha256"] = digest(probe)
            target.create("stage.json", encode(stage))
        exclusion = BASE / "ra8ci-1063ap-exclusion"
        if not os.path.lexists(exclusion):
            with base.mkdir(exclusion.name):
                pass
        with modules.trusted_fs.Directory(exclusion, private=True):
            pass
    return finished(
        modules,
        public(
            stage,
            "stage",
            "STAGED_NO_OPERATION_AUTHORITY",
            {"filesystem_probe_sha256": digest(probe)},
        ),
        snapshot,
    )


def load_namespace(packet: dict, source: bytes) -> tuple[Path, types.SimpleNamespace, dict]:
    """Verify exact staged parent/package/review bytes and the boot before each phase."""
    root = namespace(packet["namespace"])
    protect_directory(root)
    stage = json.loads(read_private(root / "stage.json"))
    require(
        stage["contract"] == "ra8ci-1063as-stage-v1"
        and stage["namespace"] == packet["namespace"]
        and stage["package_sha256"] == PACKAGE_SEAL
        and stage["review_sha256"] == REVIEW_SEAL
        and stage["boot_sha256"] == boot_identity()
        and stage["execution_sha256"] == digest(execution_identity())
        and stage["parent_sha256"] == sha(source) == sha(read_private(root / "parent_dataset.py")),
        "staged parent/host/boot identity",
    )
    protect_directory(root / "filesystem-probe")
    require(
        digest(json.loads(read_private(root / "filesystem-probe" / "result.json")))
        == stage["filesystem_probe_sha256"],
        "retained filesystem probe",
    )
    files = disk_payload(root / "package", PACKAGE_SEAL)
    review = disk_payload(root / "review", REVIEW_SEAL)
    modules = load_modules(files, root / "package")
    with modules.trusted_fs.Directory(root / "runtime", private=True) as runtime:
        require(
            json.loads(runtime.read("review.json")) == derived_review(review),
            "retained exact review",
        )
    return root, modules, stage


def preflight(root: Path, modules: types.SimpleNamespace, stage: dict) -> dict:
    """Collect one fresh private preflight without creating execution authority."""
    with context(modules, root) as ctx:
        ctx.runtime.create("preflight-started.json", encode({"at": time.time()}))
        snapshot = observe(modules, ctx.base_guard)
        modules.metadata_v3.preconditions(snapshot, PHASE)
        require(digest(snapshot["host"]) == stage["host_sha256"], "fresh host identity")
        value = {
            "contract": "ra8ci-1063ap-preflight-v4",
            "phase": PHASE,
            "snapshot": snapshot,
            "predecessor_sha256": None,
            "nfs_impact_sha256": None,
        }
        ctx.runtime.create("preflight.json", encode(value))
        review_sha256 = digest(json.loads(ctx.runtime.read("review.json")))
    return finished(
        modules,
        public(
            stage,
            "preflight",
            "PREFLIGHT_PASS_NO_EXECUTION_AUTHORITY",
            {
                "preflight_sha256": digest(value),
                "review_sha256": review_sha256,
                "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
                "snapshot_end_epoch": snapshot["end"],
                "available_bytes": snapshot["available"],
            },
        ),
        snapshot,
    )


def apply(root: Path, modules: types.SimpleNamespace, stage: dict, authority: dict) -> dict:
    """Consume a separate exact parent decision for one dataset apply attempt."""
    with context(modules, root) as ctx:
        preflight, review = [
            json.loads(ctx.runtime.read(name)) for name in ("preflight.json", "review.json")
        ]
        require(authority["transaction_id"] == stage["namespace"], "parent namespace decision")
        modules.authority_v3.apply_gate(
            authority, preflight, review, PHASE, PACKAGE_SEAL, time.time()
        )
        ctx.runtime.create("apply-started.json", encode({"authority_sha256": digest(authority)}))
        ctx.runtime.create("approval.json", encode(authority))
        journal = modules.transaction_v3.apply(ctx)
        checked = modules.journal_v3.verify_retained(journal, PHASE, PACKAGE_SEAL)
        result = {
            "intent_sha256": digest(checked["intent"]),
            "post_sha256": digest(checked["post"]),
            "commands_sha256": digest(checked["commands"]),
            "plan_sha256": digest(modules.plan_v3.plan(PHASE)),
        }
        ctx.runtime.create("apply-result.json", encode(result))
    return finished(
        modules,
        public(stage, "apply", "POSTCHECK_PASS_RECEIVE_PENDING", result),
        checked["after"],
        authority,
    )


def receive(root: Path, modules: types.SimpleNamespace, stage: dict, authority: dict) -> dict:
    """Capture only the normal receive return into the protected parent handoff."""
    with context(modules, root) as ctx:
        result = json.loads(ctx.runtime.read("apply-result.json"))
        require(
            authority["intent_sha256"] == result["intent_sha256"]
            and authority["post_sha256"] == result["post_sha256"]
            and authority["commands_sha256"] == result["commands_sha256"],
            "parent apply binding",
        )
        with modules.trusted_fs.Directory(root / "runtime" / "transaction", private=True) as tx:
            intent = json.loads(tx.read("intent.json"))
        require(intent["transaction_id"] == stage["namespace"], "receive namespace")
        modules.authority_v3.deadline(authority, time.time())
        ctx.runtime.create("receive-started.json", encode({"authority_sha256": digest(authority)}))
        ctx.runtime.create("receive-review.json", encode(authority))
        bundle = modules.transaction_v3.receive(ctx)
        # Never read complete.json to reconstruct a failed or missing return.
        modules.authority_v3.deadline(authority, time.time())
        raw = encode(bundle)
        ctx.runtime.create("dataset-predecessor.json", raw)
        require(ctx.runtime.read("dataset-predecessor.json") == raw, "protected handoff bytes")
    return finished(
        modules,
        public(
            stage,
            "receive",
            "PARENT_RECEIVED",
            {
                "handoff_sha256": sha(raw),
                "target_guid": bundle["receipt"]["target_guid"],
                "intent_sha256": bundle["receipt"]["intent_sha256"],
                "post_sha256": bundle["receipt"]["post_sha256"],
                "receipt_sha256": digest(bundle["receipt"]),
            },
        ),
        bundle["fresh"],
        authority,
    )


def run(packet: dict, source: bytes) -> dict:
    """Expose only four explicitly scoped modes; no automatic apply or retry."""
    require(
        type(packet) is dict and packet.get("mode") in {"stage", "preflight", "apply", "receive"},
        "parent mode",
    )
    namespace(packet["namespace"])
    clean_environment()
    if packet["mode"] == "stage":
        return stage_packet(packet, source)
    wanted = {"mode", "namespace"} | ({"authority"} if packet["mode"] != "preflight" else set())
    require(set(packet) == wanted, "parent phase fields")
    root, modules, stage = load_namespace(packet, source)
    if packet["mode"] == "preflight":
        return preflight(root, modules, stage)
    return (apply if packet["mode"] == "apply" else receive)(
        root, modules, stage, packet["authority"]
    )


def main() -> int:
    """Emit only typed outcomes; suppress private exception diagnostics at this boundary."""
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        require(len(raw) <= MAX_INPUT, "parent packet size")
        result = run(json.loads(raw), Path(__file__).read_bytes())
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
