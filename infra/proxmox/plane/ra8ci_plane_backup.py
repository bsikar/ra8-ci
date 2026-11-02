#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Controller-pulled encrypted state exports and isolated offline archive verification."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ra8ci_plane_backup_repository import (
    MountGuard,
    copy_weekly,
    digest,
    inventory,
    job_lock,
    read_point,
    retain,
    sync_directory,
    write_private,
)
from ra8ci_plane_backup_source import (
    MAX_OBJECT,
    MAX_TOTAL,
    MAX_VERSIONS,
    S3,
    BackupError,
    Config,
    load_config,
    private_path,
    require,
    validate_keys,
    validate_modified,
    versions,
)
from ra8ci_plane_probes import _verify_encrypted_state_payload as verify_envelope
from ra8ci_plane_state import StateStoreError, safe_path, verify_file_sha256

AGE_TIMEOUT = 180
JOB_TIMEOUT = 1800
MANIFEST_LIMIT = 8 * 1024 * 1024
ARCHIVE_LIMIT = MAX_TOTAL + MANIFEST_LIMIT + MAX_VERSIONS * 2048


def json_bytes(value: object) -> bytes:
    """Use deterministic bytes for manifests and local commit receipts."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def add_member(archive: tarfile.TarFile, name: str, body: bytes) -> None:
    """Write regular members only, with no site ownership or host metadata."""
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(body), 0o600, 0
    archive.addfile(info, io.BytesIO(body))


def package(config: Config, client: S3, path: Path, created: dt.datetime) -> None:
    """Pin identities and require unchanged complete pre/post listings, never a snapshot claim."""
    selected = versions(client, config.keys)
    records = []
    total = 0
    with path.open("xb") as output, tarfile.open(fileobj=output, mode="w") as archive:
        path.chmod(0o600)
        for index, version in enumerate(selected):
            record = {
                "key": version.key,
                "version": version.version,
                "latest": version.latest,
                "deleted": version.deleted,
                "modified": version.modified,
            }
            if not version.deleted:
                body = client.get(version.key, {"versionId": version.version})
                require(0 < len(body) <= MAX_OBJECT, "invalid state object size")
                total += len(body)
                require(total <= MAX_TOTAL, "backup exceeds total size bound")
                verify_envelope(body.decode("utf-8"))
                name = f"objects/{index:04d}.json"
                add_member(archive, name, body)
                record.update(file=name, size=len(body), sha256=hashlib.sha256(body).hexdigest())
            records.append(record)
        require(versions(client, config.keys) == selected, "state history changed during export")
        manifest = {
            "schema": 1,
            "series": config.series,
            "created": created.isoformat(),
            "bucket": config.bucket,
            "region": config.region,
            "keys": list(config.keys),
            "boundary": "pinned-version-ids-identical-pre-post-listings",
            "versions": records,
        }
        encoded = json_bytes(manifest)
        require(len(encoded) <= MANIFEST_LIMIT, "manifest exceeds bound")
        add_member(archive, "manifest.json", encoded)


def age_command(binary: Path, pin: str, args: list[str], source: Path, target: Path) -> None:
    """Check the preinstalled binary, bound execution, suppress all arbitrary diagnostics."""
    safe_path(binary)
    verify_file_sha256(binary, pin)
    trusted_executable(binary)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    env = {"PATH": str(binary.parent), "LANG": "C"}
    with source.open("rb") as incoming, os.fdopen(fd, "wb") as outgoing:
        try:
            result = subprocess.run(  # noqa: S603 -- pinned executable, fixed flags, no shell
                [str(binary), *args],
                stdin=incoming,
                stdout=outgoing,
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=AGE_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            message = "age failed or timed out"
            raise BackupError(message) from None
        require(result.returncode == 0, "age failed")
        outgoing.flush()
        os.fsync(outgoing.fileno())
    require(0 < target.stat().st_size <= ARCHIVE_LIMIT, "age output outside size bound")


def trusted_executable(binary: Path) -> None:
    """Require executable ancestors controlled by root/job identity and never group writable."""
    for path in (binary, *binary.parents):
        info = path.stat()
        require(
            info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022,
            "unsafe age executable path",
        )


def publish(config: Config, client: S3, guard: MountGuard, created: dt.datetime) -> Path:
    """Publish a complete fsynced directory atomically; errors leave earlier points untouched."""
    points = inventory(config.repository, config.series)
    require(
        not any(p.created.date() >= created.date() for p in points),
        "daily point exists or controller clock moved backwards",
    )
    week = created.isocalendar()[:2]
    weekly = not any(point.week == week and point.weekly for point in points)
    token = uuid.uuid4().hex
    final = config.repository / f"point-{created.strftime('%Y%m%dT%H%M%SZ')}-{token}"
    guard.check()
    with staging_area(guard) as staging:
        packed, ciphertext = staging / "export.tar", staging / "state.age"
        package(config, client, packed, created)
        guard.check()
        age_command(
            config.age_binary,
            config.age_sha256,
            ["--encrypt", "--recipient", config.recipient],
            packed,
            ciphertext,
        )
        packed.unlink()
        checksum = digest(ciphertext)
        guard.check()
        if weekly:
            copy_weekly(ciphertext, staging / "weekly.age")
            require(digest(staging / "weekly.age") == checksum, "weekly copy failed")
        receipt = {
            "schema": 1,
            "series": config.series,
            "created": created.isoformat(),
            "sha256": checksum,
            "weekly": weekly,
        }
        write_private(staging / "receipt.json", json_bytes(receipt))
        sync_directory(staging)
        guard.check()
        require(not final.exists(), "recovery point collision")
        staging.rename(final)
        sync_directory(config.repository)
    committed = read_point(final, config.series)
    retain(guard, [*points, committed])
    return final


@contextmanager
def staging_area(guard: MountGuard) -> Iterator[Path]:
    """Clean only fixed owned staging children, rechecking mount identity even on failure."""
    guard.check()
    path = Path(tempfile.mkdtemp(prefix=".pending-", dir=guard.config.repository))
    path.chmod(0o700)
    try:
        yield path
    finally:
        guard.check()
        if path.exists():
            private_path(path, directory=True)
            children = list(path.iterdir())
            require(
                {p.name for p in children}
                <= {"export.tar", "state.age", "weekly.age", "receipt.json"},
                "unsafe staging children",
            )
            for child in children:
                private_path(child)
            for child in children:
                guard.check()
                child.unlink()
            path.rmdir()


def backup(config: Config) -> Path:
    """Hold a per-repository kernel lock over export, commit and retention."""
    guard = MountGuard(config)
    guard.check()
    with job_lock(config.repository):
        return publish(config, S3(config), guard, dt.datetime.now(dt.UTC).replace(microsecond=0))


def load_selection(path: Path) -> dict:
    """Trust only an operator-provided receipt/selection independent of the archive."""
    private_path(path)
    require(path.stat().st_size <= MANIFEST_LIMIT, "oversized recovery selection")
    data = json.loads(path.read_bytes())
    require(
        isinstance(data, dict)
        and set(data) == {"series", "bucket", "region", "keys", "sha256", "created"},
        "invalid recovery selection",
    )
    require(list(validate_keys(data["keys"])) == data["keys"], "invalid recovery keys")
    return data


def read_members(path: Path) -> dict[str, bytes]:
    """Inspect an uncompressed bounded tar without ever invoking filesystem extraction."""
    require(path.stat().st_size <= ARCHIVE_LIMIT, "recovery archive exceeds bound")
    result = {}
    total = 0
    with tarfile.open(path, mode="r:") as archive:
        for member in archive:
            require(member.isfile() and not member.pax_headers, "non-regular archive member")
            require(
                member.name not in result and len(result) <= MAX_VERSIONS,
                "duplicate/excess members",
            )
            limit = MANIFEST_LIMIT if member.name == "manifest.json" else MAX_OBJECT
            require(0 < member.size <= limit, "archive member outside size bound")
            total += member.size
            require(total <= MAX_TOTAL + MANIFEST_LIMIT, "archive contents exceed bound")
            stream = archive.extractfile(member)
            require(stream is not None, "unreadable archive member")
            result[member.name] = stream.read()
    return result


def validate_record(record: dict, body: bytes) -> None:
    """Verify state envelope, size and digest before making any recovered objects available."""
    require(
        set(record)
        == {"key", "version", "latest", "deleted", "modified", "file", "size", "sha256"},
        "invalid state record",
    )
    require(
        record["size"] == len(body) and record["sha256"] == hashlib.sha256(body).hexdigest(),
        "state integrity check failed",
    )
    verify_envelope(body.decode("utf-8"))


def validate_manifest(members: dict[str, bytes], selection: dict) -> dict:
    """Require exact identity, version uniqueness, current states and a closed member set."""
    manifest = json.loads(members["manifest.json"])
    require(
        isinstance(manifest, dict)
        and set(manifest)
        == {"schema", "series", "created", "bucket", "region", "keys", "boundary", "versions"},
        "invalid manifest",
    )
    require(
        manifest["schema"] == 1
        and manifest["boundary"] == "pinned-version-ids-identical-pre-post-listings",
        "unsupported manifest schema/boundary",
    )
    for name in ("series", "created", "bucket", "region", "keys"):
        require(manifest[name] == selection[name], "recovery identity or key selection mismatch")
    records = manifest["versions"]
    require(
        isinstance(records, list) and 0 < len(records) <= MAX_VERSIONS, "invalid version records"
    )
    seen, files = set(), {"manifest.json"}
    for index, record in enumerate(records):
        validate_identity(record, selection["keys"], seen)
        if record["deleted"]:
            require(
                set(record) == {"key", "version", "latest", "deleted", "modified"},
                "invalid delete marker",
            )
        else:
            name = f"objects/{index:04d}.json"
            require(record["file"] == name and name in members, "missing or unsafe state member")
            validate_record(record, members[name])
            files.add(name)
    require(set(members) == files, "unlisted archive members")
    for key in selection["keys"]:
        latest = [r for r in records if r["key"] == key and r["latest"]]
        require(len(latest) == 1 and not latest[0]["deleted"], "invalid current state selection")
    return manifest


def validate_identity(record: dict, keys: list[str], seen: set[tuple[str, str]]) -> None:
    """Reject unexpected keys, null/duplicate identities and non-boolean flags."""
    require(isinstance(record, dict) and record.get("key") in keys, "unapproved recovered key")
    version = record.get("version")
    require(
        isinstance(version, str) and bool(version) and version != "null", "invalid version identity"
    )
    require(
        type(record.get("latest")) is bool and type(record.get("deleted")) is bool,
        "invalid version flags",
    )
    identity = record["key"], version
    require(identity not in seen, "duplicate recovered version")
    validate_modified(record.get("modified"))
    seen.add(identity)


def recover(args: argparse.Namespace) -> None:
    """Decrypt using separate escrow, validate, then publish encrypted objects in a new sandbox."""
    selection = load_selection(args.selection)
    private_path(args.identity)
    private_path(args.archive)
    require(digest(args.archive) == selection["sha256"], "artifact checksum mismatch")
    safe_path(args.output)
    require(not args.output.exists(), "recovery output already exists")
    private_path(args.output.parent, directory=True)
    with tempfile.TemporaryDirectory(prefix=".recovery-", dir=args.output.parent) as temporary:
        staging = Path(temporary)
        staging.chmod(0o700)
        packed = staging / "export.tar"
        age_command(
            args.age_binary,
            args.age_sha256,
            ["--decrypt", "--identity", str(args.identity)],
            args.archive,
            packed,
        )
        members = read_members(packed)
        validate_manifest(members, selection)
        packed.unlink()
        for name, content in members.items():
            target = staging / name
            if target.parent != staging:
                target.parent.mkdir(mode=0o700, exist_ok=True)
            write_private(target, content)
        if (staging / "objects").exists():
            sync_directory(staging / "objects")
        sync_directory(staging)
        staging.rename(args.output)
        sync_directory(args.output.parent)


def interrupted(_number: int, _frame: object) -> None:
    """Unwind context managers on systemd stop/timeout; the CLI emits a fixed message."""
    raise KeyboardInterrupt


def main() -> int:
    """Linux-only operational entrypoint with a whole-job deadline and sanitized errors."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("backup")
    export.add_argument("--config", required=True, type=Path)
    verify = commands.add_parser("recover")
    for name in ("selection", "identity", "archive", "output", "age-binary"):
        verify.add_argument("--" + name, required=True, type=Path)
    verify.add_argument("--age-sha256", required=True)
    args = parser.parse_args()
    try:
        require(sys.platform == "linux", "operational commands require Linux")
        os.umask(0o077)
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM):
            signal.signal(number, interrupted)
        signal.alarm(JOB_TIMEOUT)
        if args.command == "backup":
            backup(load_config(args.config))
        else:
            recover(args)
        print("state backup operation successful")
    except (BackupError, StateStoreError):
        print("state backup rejected by safety or integrity checks", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError):
        print("state backup input, transport or filesystem operation failed", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("state backup interrupted; inspect repository before retry", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
