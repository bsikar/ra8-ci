"""Offline fixtures: paginated S3 and checksum framing, never real age encryption."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import subprocess
import tempfile
import types
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

import ra8ci_plane_backup as backup
import ra8ci_plane_backup_repository as repository
import ra8ci_plane_backup_source as source
from ra8ci_plane_state import safe_path

SCRATCH: Path | None = None
WHEN = dt.datetime(2026, 1, 1, 2, 0, tzinfo=dt.UTC)
FAKE_HEADER = b"OFFLINE-AGE-FAKE\n"
REAL_RUN = subprocess.run
FIXTURE_CREDENTIAL = "DUMMY_NOT_A_SECRET"


def require(condition: object) -> None:
    """Keep test assertions active even with python -O."""
    if not condition:
        message = "offline regression expectation failed"
        raise AssertionError(message)


def rejects(
    operation: Callable[[], object], exception: type[BaseException] = source.BackupError
) -> str:
    """Prove the operation fails and return the diagnostic for redaction checks."""
    try:
        operation()
    except exception as error:
        return str(error)
    message = "unsafe operation succeeded"
    raise AssertionError(message)


def envelope() -> bytes:
    """Match the pinned OpenTofu v0 PBKDF2/AES-GCM envelope shape using dummy ciphertext."""
    metadata = {"iterations": 1000, "key_length": 32, "hash_function": "sha256", "salt": "c2FsdA=="}
    return backup.json_bytes(
        {
            "encryption_version": "v0",
            "encrypted_data": base64.b64encode(b"x" * 64).decode(),
            "meta": {
                "key_provider.pbkdf2.fixture": base64.b64encode(
                    backup.json_bytes(metadata)
                ).decode()
            },
        }
    )


def portable_private(path: Path, *, directory: bool = False) -> None:
    """Preserve real symlink/type checks; POSIX owner/mode gates have separate metadata tests."""
    safe_path(path)
    require(path.is_dir() if directory else path.is_file())


def fake_age(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
    """Model process streams and corruption failures without pretending to be age."""
    incoming, outgoing = kwargs["stdin"], kwargs["stdout"]
    require(kwargs["timeout"] == backup.AGE_TIMEOUT)
    require(kwargs["stderr"] == subprocess.DEVNULL)
    data = incoming.read()
    if "--encrypt" in argv:
        result = FAKE_HEADER + hashlib.sha256(data).digest() + data
    else:
        require(data.startswith(FAKE_HEADER))
        checksum, body = data[len(FAKE_HEADER) :][:32], data[len(FAKE_HEADER) + 32 :]
        if hashlib.sha256(body).digest() != checksum:
            return subprocess.CompletedProcess(argv, 1)
        result = body
    outgoing.write(result)
    return subprocess.CompletedProcess(argv, 0)


class FakeS3:
    """Exact GET-only transport with two pages, historical deletion and a prefix neighbour."""

    def __init__(self) -> None:
        """Every fixture starts with the same stable version history."""
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.rows = [("v-new", True, False), ("v-deleted", False, True), ("v-old", False, False)]
        self.payload = envelope()
        self.fail: str | None = None
        self.changed = False

    def get(self, key: str = "", query: dict[str, str] | None = None) -> bytes:
        """Exercise real listing parser while simulating failures at requested boundaries."""
        query = query or {}
        self.calls.append((key, query))
        if self.fail == "read" and key:
            message = "fixture retrieval failure"
            raise source.BackupError(message)
        if key:
            require(set(query) == {"versionId"})
            require(query["versionId"] in ("v-new", "v-old"))
            return self.payload
        count = sum(not k and "key-marker" not in q for k, q in self.calls)
        rows = self.rows if "key-marker" not in query else self.rows[1:]
        if "key-marker" not in query:
            rows = rows[:1]
        root = ET.Element("ListVersionsResult")
        ET.SubElement(root, "Prefix").text = query["prefix"]
        truncated = "key-marker" not in query
        ET.SubElement(root, "IsTruncated").text = "true" if truncated else "false"
        if truncated:
            ET.SubElement(root, "NextKeyMarker").text = query["prefix"]
            ET.SubElement(root, "NextVersionIdMarker").text = "v-new"
        for version, latest, deleted in rows:
            item = ET.SubElement(root, "DeleteMarker" if deleted else "Version")
            ET.SubElement(item, "Key").text = query["prefix"]
            ET.SubElement(item, "VersionId").text = version + (
                "-changed" if self.changed and count > 1 else ""
            )
            ET.SubElement(item, "IsLatest").text = "true" if latest else "false"
            ET.SubElement(item, "LastModified").text = "2025-12-31T23:00:00.000Z"
        neighbour = ET.SubElement(root, "Version")
        ET.SubElement(neighbour, "Key").text = query["prefix"] + ".tflock"
        ET.SubElement(neighbour, "VersionId").text = "neighbour-lock"
        ET.SubElement(neighbour, "IsLatest").text = "true"
        if self.fail == "listing" and not truncated:
            return b"<ListVersionsResult>"
        return ET.tostring(root)


def configuration(root: Path) -> source.Config:
    """Use reserved origins and dynamically allocated temporary paths, with no site data."""
    mount = root / "mount"
    repo = mount / "series"
    repo.mkdir(parents=True, mode=0o700)
    binary, ca = root / "age-fixture", root / "ca-fixture"
    binary.write_bytes(b"fixture only, never executed")
    ca.write_bytes(b"fixture CA, never used for network")
    return source.Config(
        endpoint="https://state.example.invalid",
        ca=ca,
        bucket="fixture-state",
        region="us-east-1",
        access_key="READ_ONLY_FIXTURE",
        secret_key=FIXTURE_CREDENTIAL,
        keys=("production/main.tfstate",),
        recipient="age1" + "q" * 58,
        mountpoint=mount,
        mount_source="storage.example.invalid:/fixture",
        mount_fs="nfs4",
        mount_root="/",
        repository=repo,
        series="fixture",
        age_binary=binary,
        age_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        identity_role="backup-read-only",
    )


@contextmanager
def fixture() -> Iterator[tuple[Path, source.Config, FakeS3, repository.MountGuard]]:
    """Keep all temporary bytes inside the caller-designated candidate scratch directory."""
    require(SCRATCH is not None)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as temporary, ExitStack() as stack:
        root = Path(temporary)
        config = configuration(root)
        mount = repository.Mount(
            config.mountpoint,
            config.mount_source,
            config.mount_fs,
            config.mount_root,
            "fixture-mount-id",
            config.repository.stat().st_dev,
            writable=True,
        )
        guard = repository.MountGuard(config, lambda: [mount])
        for module in (source, repository, backup):
            stack.enter_context(patch.object(module, "private_path", portable_private))
        stack.enter_context(patch.object(backup, "trusted_executable"))
        if repository.os.name == "nt":
            stack.enter_context(patch.object(repository, "sync_directory"))
            stack.enter_context(patch.object(backup, "sync_directory"))
        stack.enter_context(patch.object(backup.subprocess, "run", side_effect=fake_age))
        guard.check()
        yield root, config, FakeS3(), guard


def selection(point: Path, config: source.Config) -> dict:
    """Build a separately held trusted receipt for isolated recovery tests."""
    receipt = json.loads((point / "receipt.json").read_bytes())
    return {
        "series": config.series,
        "bucket": config.bucket,
        "region": config.region,
        "keys": list(config.keys),
        "created": receipt["created"],
        "sha256": receipt["sha256"],
    }


def recovery_args(root: Path, point: Path, config: source.Config) -> types.SimpleNamespace:
    """Supply an independent dummy identity file, never an identity inside a backup bundle."""
    identity, selected = root / "identity", root / "selection.json"
    identity.write_bytes(b"fixture-escrow-identity")
    selected.write_bytes(backup.json_bytes(selection(point, config)))
    return types.SimpleNamespace(
        selection=selected,
        identity=identity,
        archive=point / "state.age",
        output=root / "recovered",
        age_binary=config.age_binary,
        age_sha256=config.age_sha256,
    )


def point_after(
    config: source.Config, client: FakeS3, guard: repository.MountGuard, offset: int = 0
) -> Path:
    """Publish one deterministic UTC daily fixture through the full export pipeline."""
    return backup.publish(config, client, guard, WHEN + dt.timedelta(days=offset))
