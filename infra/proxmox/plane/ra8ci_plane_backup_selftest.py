#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline regression entrypoint; no sockets, production credentials or infrastructure mutation."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import socket
import stat
import subprocess
import sys
import tarfile
import types
import urllib.error
from pathlib import Path
from unittest.mock import patch

import ra8ci_plane_backup as backup
import ra8ci_plane_backup_fixtures as fixtures
import ra8ci_plane_backup_repository as repository
import ra8ci_plane_backup_source as source
from ra8ci_plane_backup_fixtures import fixture, point_after, rejects, require
from ra8ci_plane_state import StateStoreError


def test_export_and_isolated_recovery() -> None:
    """Exercise fixture export, atomic publication, independent weekly copy and recovery."""
    with fixture() as (root, config, client, guard):
        with repository.job_lock(config.repository):
            point = point_after(config, client, guard)
        metadata = repository.read_point(point, config.series)
        require(metadata.weekly)
        require((point / "weekly.age").read_bytes() == (point / "state.age").read_bytes())
        reads = [(key, query["versionId"]) for key, query in client.calls if key]
        require(reads == [(config.keys[0], "v-new"), (config.keys[0], "v-old")])
        args = fixtures.recovery_args(root, point, config)
        backup.recover(args)
        manifest = json.loads((args.output / "manifest.json").read_bytes())
        require(len(manifest["versions"]) == len(client.rows))
        require(len(list((args.output / "objects").iterdir())) == len(reads))
        for path in (args.output / "objects").iterdir():
            require(path.read_bytes() == fixtures.envelope())
        rejects(lambda: backup.recover(args))
        require(not any(p.name.startswith(".pending-") for p in config.repository.iterdir()))


def test_selection_and_configuration() -> None:
    """Reject probe/lock/unsafe keys, writer role, URL injection and malformed config."""
    for keys in (
        [],
        ["probe.tfstate"],
        ["selftest/main.tfstate"],
        ["a.tfstate.tflock"],
        ["../main.tfstate"],
        ["x//main.tfstate"],
        ["*.tfstate"],
        ["a.tfstate"] * 2,
    ):
        rejects(lambda k=keys: source.validate_keys(k))
    with fixture() as (root, config, _client, _guard):
        for field, value in (
            ("endpoint", "http://state.example.invalid"),
            ("endpoint", "https://user:password@state.example.invalid"),
            ("identity_role", "writer"),
            ("recipient", "AGE-SECRET-KEY-DUMMY"),
            ("mount_fs", "ext4"),
            ("access_key", "bad\nvalue"),
        ):
            rejects(
                lambda f=field, v=value: dataclasses.replace(config, **{f: v}),
                (source.BackupError, StateStoreError),
            )
        require("DUMMY" not in repr(config) and "READ_ONLY" not in repr(config))
        data = dataclasses.asdict(config)
        for key, value in data.items():
            if isinstance(value, Path):
                data[key] = str(value)
        path = root / "config.json"
        path.write_bytes(backup.json_bytes(data))
        require(source.load_config(path) == config)
        data["admin_secret_key"] = fixtures.FIXTURE_CREDENTIAL
        path.write_bytes(backup.json_bytes(data))
        rejects(lambda: source.load_config(path))


def test_history_and_failed_requests() -> None:
    """Fail on partial listing/read and on concurrent changes without replacing good points."""
    for failure in ("read", "listing", "changed", "plaintext"):
        with fixture() as (_root, config, client, guard):
            good = point_after(config, client, guard)
            before = (good / "state.age").read_bytes()
            client.calls.clear()
            if failure == "changed":
                client.changed = True
            elif failure == "plaintext":
                client.payload = b'{"version":4,"resources":[]}'
            else:
                client.fail = failure
            rejects(
                lambda: point_after(config, client, guard, 1),
                (source.BackupError, StateStoreError, source.ET.ParseError),
            )
            require((good / "state.age").read_bytes() == before)
            require(list(config.repository.iterdir()) == [good])


def test_pagination_and_exact_keys() -> None:
    """Reject null IDs, duplicate/cyclic pages, empty histories and deleted current state."""
    with fixture() as (_root, config, client, _guard):
        selected = source.versions(client, config.keys)
        require({v.version for v in selected} == {"v-new", "v-old", "v-deleted"})
        for rows in (
            [],
            [("null", True, False)],
            [("v", True, True)],
            [("v", True, False), ("v", False, False)],
        ):
            client.rows = rows
            rejects(lambda: source.versions(client, config.keys))
        client.rows = [("v", True, False)]
        original = client.get

        def cycling(key: str = "", query: dict | None = None) -> bytes:
            """Ignore continuation so the production parser must detect a repeated marker."""
            return original(key, {k: v for k, v in (query or {}).items() if "marker" not in k})

        with patch.object(client, "get", side_effect=cycling):
            rejects(lambda: source.versions(client, config.keys))


def test_mount_failures() -> None:
    """Reject local fallback, identity/namespace changes, read-only mounts and nested mounts."""
    with fixture() as (_root, config, _client, guard):
        mount = guard.pinned
        require(mount is not None)
        for entries in (
            [],
            [dataclasses.replace(mount, source="foreign")],
            [dataclasses.replace(mount, writable=False)],
            [dataclasses.replace(mount, identity="new-id")],
            [dataclasses.replace(mount, device=mount.device + 1)],
            [mount, dataclasses.replace(mount, target=config.repository)],
            [mount, dataclasses.replace(mount, target=config.repository / "mounted-point")],
        ):
            guard.reader = lambda e=entries: e
            rejects(guard.check)
        require(not list(config.repository.iterdir()))


def test_interruption_and_publication_failure() -> None:
    """Age failures/timeouts/signals, short copies and failed rename never trigger retention."""
    for failure in ("exit", "timeout", "interrupt", "copy", "rename"):
        with fixture() as (_root, config, client, guard):
            point = point_after(config, client, guard)
            checksum = repository.digest(point / "state.age")

            def bad_age(
                argv: list[str], *, mode: str = failure, **kwargs: object
            ) -> subprocess.CompletedProcess:
                """Write partial output before raising or returning a nonzero exit."""
                kwargs["stdout"].write(b"partial")
                if mode == "timeout":
                    raise subprocess.TimeoutExpired(argv, 1, stderr="DUMMY_PRIVATE")
                if mode == "interrupt":
                    raise KeyboardInterrupt
                return subprocess.CompletedProcess(argv, 1)

            if failure == "copy":
                target, effect = "copy_weekly", OSError("fixture full destination")
            elif failure == "rename":
                target, effect = "rename", OSError("fixture publication failure")
            else:
                target, effect = "run", bad_age
            owner = (
                backup if failure == "copy" else Path if failure == "rename" else backup.subprocess
            )
            with (
                patch.object(owner, target, side_effect=effect),
                patch.object(backup, "retain") as prune,
            ):
                rejects(
                    lambda: point_after(config, client, guard, 7),
                    (source.BackupError, OSError, KeyboardInterrupt),
                )
                prune.assert_not_called()
            require(repository.digest(point / "state.age") == checksum)
            require(list(config.repository.iterdir()) == [point])


def test_mount_lost_before_publication() -> None:
    """A lost mount forbids both publication and cleanup, leaving a bounded partial for review."""
    with fixture() as (_root, config, client, guard):
        original = fixtures.fake_age

        def lose_mount(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
            """Simulate the mount disappearing once age has produced the pending ciphertext."""
            result = original(argv, **kwargs)
            guard.reader = list
            return result

        with patch.object(backup.subprocess, "run", side_effect=lose_mount):
            rejects(lambda: point_after(config, client, guard))
        require(all(p.name.startswith(".pending-") for p in config.repository.iterdir()))
        require(len(list(config.repository.iterdir())) == 1)


def test_overlap_and_duplicate_date() -> None:
    """Use a real native kernel lock, and disallow duplicate dates or clock rollback."""
    with fixture() as (_root, config, client, guard):
        with repository.job_lock(config.repository):
            rejects(lambda: take_lock(config.repository))
        with repository.job_lock(config.repository):
            point_after(config, client, guard)
        for offset in (0, -1):
            rejects(lambda day=offset: point_after(config, client, guard, day))


def take_lock(path: Path) -> None:
    """Attempt another independent descriptor lock while the first is held."""
    with repository.job_lock(path):
        require(condition=False)


def test_retention_dates_and_weekly_independence() -> None:
    """Cross ISO years and sparse failed dates, preserving 14 daily and eight weekly copies."""
    with fixture() as (_root, config, client, guard):
        successful = []
        for day in range(80):
            if day % 9 == 1:
                client.fail = "read"
                rejects(lambda d=day: point_after(config, client, guard, d))
                client.fail = None
                continue
            successful.append(fixtures.WHEN.date() + dt.timedelta(days=day))
            point_after(config, client, guard, day)
        points = repository.inventory(config.repository, config.series)
        daily = {p.created.date() for p in points}
        require(set(successful[-repository.DAILY_KEEP :]) <= daily)
        weeks = {p.week for p in points if p.weekly}
        expected = sorted({(d.isocalendar().year, d.isocalendar().week) for d in successful})
        require(weeks == set(expected[-repository.WEEKLY_KEEP :]))
        require(
            any(p.created.date() < successful[-repository.DAILY_KEEP] for p in points if p.weekly)
        )
        for point in points:
            if point.weekly:
                require(
                    (point.path / "weekly.age").read_bytes()
                    == (point.path / "state.age").read_bytes()
                )


def test_tampered_archive_and_manifest() -> None:
    """Detect ciphertext changes, altered selection and invalid manifests before recovery."""
    with fixture() as (root, config, client, guard):
        point = point_after(config, client, guard)
        args = fixtures.recovery_args(root, point, config)
        original = args.archive.read_bytes()
        args.archive.write_bytes(original + b"tampered")
        rejects(lambda: backup.recover(args))
        damaged = original[:-1] + bytes([original[-1] ^ 1])
        args.archive.write_bytes(damaged)
        updated = fixtures.selection(point, config)
        updated["sha256"] = hashlib.sha256(damaged).hexdigest()
        args.selection.write_bytes(backup.json_bytes(updated))
        rejects(lambda: backup.recover(args))
        args.archive.write_bytes(original)
        selected = fixtures.selection(point, config)
        selected["keys"] = ["production/other.tfstate"]
        args.selection.write_bytes(backup.json_bytes(selected))
        rejects(lambda: backup.recover(args))
        require(not args.output.exists())
        packed = root / "plain-fixture.tar"
        backup.package(config, client, packed, fixtures.WHEN)
        members = backup.read_members(packed)
        selected = fixtures.selection(point, config)
        manifest = json.loads(members["manifest.json"])
        state_index = next(
            i for i, value in enumerate(manifest["versions"]) if not value["deleted"]
        )
        for mutate in (
            lambda m: m.update(schema=2),
            lambda m: m["versions"][state_index].update(sha256="0" * 64),
            lambda m: m["versions"][0].update(key="production/main.tfstate.tflock"),
            lambda m: m["versions"][state_index].update(file="../escape"),
            lambda m: m["versions"].append(m["versions"][0]),
        ):
            changed = json.loads(json.dumps(manifest))
            mutate(changed)
            members["manifest.json"] = backup.json_bytes(changed)
            rejects(lambda: backup.validate_manifest(members, selected))


def test_unsafe_tar_and_deletion_boundaries() -> None:
    """Reject tar links, foreign children, receipt tampering and symlinks before pruning."""
    with fixture() as (root, config, client, guard):
        point = point_after(config, client, guard)
        archive = root / "unsafe.tar"
        with tarfile.open(archive, "w") as handle:
            link = tarfile.TarInfo("objects/0000.json")
            link.type, link.linkname = tarfile.SYMTYPE, "../escape"
            handle.addfile(link)
        rejects(lambda: backup.read_members(archive))
        foreign = point / "foreign"
        foreign.write_bytes(b"must survive")
        rejects(lambda: repository.inventory(config.repository, config.series))
        require(foreign.read_bytes() == b"must survive")
        foreign.unlink()
        with patch.object(Path, "is_symlink", return_value=True):
            rejects(lambda: repository.read_point(point, config.series), StateStoreError)
        receipt = point / "receipt.json"
        data = json.loads(receipt.read_bytes())
        data["series"] = "foreign"
        receipt.write_bytes(backup.json_bytes(data))
        rejects(lambda: repository.inventory(config.repository, config.series))
        require((point / "state.age").exists())


def test_http_errors_and_redaction() -> None:
    """Exercise actual signing/URL construction and transport status/partial/TLS rejection."""
    with fixture() as (_root, config, _client, _guard):
        with (
            patch.object(source.ssl, "create_default_context"),
            patch.object(source.urllib.request, "build_opener") as build,
        ):
            client = source.S3(config)
        response = build.return_value.open.return_value.__enter__.return_value
        response.status, response.headers = (
            200,
            {"Content-Length": "7", "x-amz-version-id": "opaque+/= id"},
        )
        response.read.return_value = b"fixture"
        require(client.get(config.keys[0], {"versionId": "opaque+/= id"}) == b"fixture")
        request = build.return_value.open.call_args.args[0]
        require(request.method == "GET" and "opaque%2B%2F%3D%20id" in request.full_url)
        require(config.secret_key not in repr(request.headers))
        rejects(lambda: client.get(config.keys[0], {"versionId": "different-version"}))
        response.headers = {"Content-Length": "8"}
        rejects(client.get)
        response.status = 403
        rejects(client.get)
        for error in (urllib.error.URLError("DUMMY_PRIVATE"), OSError("DUMMY_PRIVATE")):
            build.return_value.open.side_effect = error
            message = rejects(client.get)
            require("DUMMY_PRIVATE" not in message)
        require(source.NoRedirect().redirect_request() is None)


def test_real_bounded_child_process() -> None:
    """Exercise real stdin/stdout, exit checks, timeout killing and suppressed stderr offline."""
    with fixture() as (root, _config, _client, _guard):
        binary = Path(sys.executable).resolve(strict=True)
        pin = hashlib.sha256(binary.read_bytes()).hexdigest()
        incoming = root / "input"
        incoming.write_bytes(b"encrypted fixture bytes")
        code = (
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); "
            "sys.stderr.write('DUMMY_PRIVATE')"
        )
        with patch.object(backup.subprocess, "run", fixtures.REAL_RUN):
            backup.age_command(binary, pin, ["-c", code], incoming, root / "copied")
            require((root / "copied").read_bytes() == incoming.read_bytes())
            message = rejects(
                lambda: backup.age_command(
                    binary,
                    pin,
                    ["-c", "import sys; sys.stderr.write('DUMMY_PRIVATE'); sys.exit(9)"],
                    incoming,
                    root / "failed",
                )
            )
            require("DUMMY_PRIVATE" not in message)
            with patch.object(backup, "AGE_TIMEOUT", 0.1):
                rejects(
                    lambda: backup.age_command(
                        binary,
                        pin,
                        ["-c", "import time; time.sleep(5)"],
                        incoming,
                        root / "timeout",
                    )
                )
        rejects(
            lambda: backup.age_command(binary, "0" * 64, [], incoming, root / "unpinned"),
            StateStoreError,
        )
        require(not (root / "unpinned").exists())


def test_posix_metadata_policy() -> None:
    """Run real policy logic over explicit metadata rather than bypassing owner/mode cases."""
    path = Path(__file__).absolute()
    owner = 12345
    clean = types.SimpleNamespace(st_uid=owner, st_mode=stat.S_IFREG | 0o600)
    ancestor = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
    with (
        patch.object(source.os, "geteuid", return_value=owner, create=True),
        patch.object(Path, "stat", return_value=ancestor),
        patch.object(Path, "lstat", return_value=clean),
    ):
        source.private_path(path)
        for info in (
            types.SimpleNamespace(st_uid=owner + 1, st_mode=clean.st_mode),
            types.SimpleNamespace(st_uid=owner, st_mode=stat.S_IFREG | 0o644),
            types.SimpleNamespace(st_uid=owner, st_mode=stat.S_IFIFO | 0o600),
        ):
            with patch.object(Path, "lstat", return_value=info):
                rejects(lambda: source.private_path(path))
        with patch.object(
            Path, "stat", return_value=types.SimpleNamespace(st_uid=0, st_mode=0o777)
        ):
            rejects(lambda: source.private_path(path))


def test_mountinfo_parser() -> None:
    """Parse kernel fields including escaped mount roots and both read-only indicators."""
    device = 55
    text = "42 1 0:55 / /fixture rw,relatime - nfs4 storage.example.invalid:/fixture rw\n"
    with (
        patch.object(Path, "read_text", return_value=text),
        patch.object(repository.os, "makedev", return_value=55, create=True),
    ):
        mounts = repository.read_mounts()
        require(len(mounts) == 1 and mounts[0].writable and mounts[0].identity == "42")
        require(mounts[0].filesystem == "nfs4" and mounts[0].device == device)
    require(repository.unescape(r"/fixture\040space") == "/fixture space")
    for changed in (text.replace("rw,relatime", "ro,relatime"), text.replace(" rw\n", " ro\n")):
        with (
            patch.object(Path, "read_text", return_value=changed),
            patch.object(repository.os, "makedev", return_value=55, create=True),
        ):
            require(not repository.read_mounts()[0].writable)


def test_retention_deletion_guard() -> None:
    """Refuse an outside path even when handed an otherwise plausible expired-point list."""
    with fixture() as (root, config, _client, guard):
        outside = root / "outside"
        outside.mkdir()
        marker = outside / "state.age"
        marker.write_bytes(b"must survive")
        points = [
            repository.Point(
                outside if i == 0 else config.repository / f"unused-{i}",
                fixtures.WHEN + dt.timedelta(days=i),
                weekly=False,
                checksum="fixture",
            )
            for i in range(repository.DAILY_KEEP + 1)
        ]
        rejects(lambda: repository.retain(guard, points))
        require(marker.read_bytes() == b"must survive")


def test_failed_fsync_and_missing_member() -> None:
    """A durability failure cannot publish or prune; absent archive members cannot recover."""
    with fixture() as (root, config, client, guard):
        with (
            patch.object(backup.os, "fsync", side_effect=OSError("fixture unavailable storage")),
            patch.object(backup, "retain") as prune,
        ):
            rejects(lambda: point_after(config, client, guard), OSError)
            prune.assert_not_called()
        require(not list(config.repository.iterdir()))
        point = point_after(config, client, guard)
        packed = root / "fixture.tar"
        backup.package(config, client, packed, fixtures.WHEN)
        members = backup.read_members(packed)
        del members[next(name for name in members if name.startswith("objects/"))]
        rejects(lambda: backup.validate_manifest(members, fixtures.selection(point, config)))


def main() -> int:
    """Deny network syscalls and require all temporary paths under the nominated scratch root."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", required=True, type=Path)
    args = parser.parse_args()
    args.scratch.mkdir(parents=True, exist_ok=True)
    fixtures.SCRATCH = args.scratch.absolute()
    tests = sorted((name, value) for name, value in globals().items() if name.startswith("test_"))
    with (
        patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden")),
        patch.object(socket.socket, "connect_ex", side_effect=AssertionError("network forbidden")),
    ):
        for name, test in tests:
            test()
            print(f"PASS {name}")
    print(f"PASS {len(tests)} offline regression groups (fake age, no live recovery claim)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
