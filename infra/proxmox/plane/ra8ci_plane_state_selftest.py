#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Offline state convergence regressions; no live hosts or secret storage."""

from __future__ import annotations

import dataclasses
import hashlib
import http.server
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import types
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import ra8ci_plane_state as state

PRIVATE_MODE = 0o600
CONFIG_MODE = 0o640
CONFIG_DIRECTORY_MODE = 0o750


def require(condition: bool) -> None:
    """Raise independently of interpreter assert optimization."""
    if not condition:
        msg = "regression expectation failed"
        raise AssertionError(msg)


def rejects(operation: Callable[[], object], exception: type[Exception] = state.ConfigError) -> str:
    """Require a failure and return its sanitized message for inspection."""
    try:
        operation()
    except exception as error:
        return str(error)
    msg = "unsafe operation unexpectedly succeeded"
    raise AssertionError(msg)


def sample() -> state.Credentials:
    """Use dummy tokens and a reserved documentation origin."""
    return state.Credentials(
        "ADMIN",
        "ADMIN_SECRET",
        "CLIENT",
        "CLIENT_SECRET",
        bucket="test-bucket",
        endpoint="https://192.0.2.1:9000",
    )


def backup_reader() -> dict:
    """A distinct reader with metadata listing and one exact state object grant."""
    return {
        "name": "backup-plane",
        "credentials": [{"accessKey": "BACKUP", "secretKey": "BACKUP_SECRET"}],
        "actions": ["List:test-bucket", "Read:test-bucket/plane/terraform.tfstate"],
    }


def test_preserve_backup_reader() -> None:
    """Convergence may preserve a reviewed reader but must never broaden or remove it."""
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "config"
        policy = json.loads(state.render_s3_json(sample()))
        policy["identities"].append(backup_reader())
        path.write_text(json.dumps(policy, indent=2) + "\n")
        before = path.read_bytes()
        require(state.preserve_credentials(path, sample()) == sample())
        require(path.read_bytes() == before)


def service_writer() -> dict:
    """Policy-only identity has no legacy permission grants."""
    return {
        "name": "service-development",
        "credentials": [{"accessKey": "SERVICE", "secretKey": "SERVICE_SECRET"}],
        "actions": [],
    }


def test_preserve_service_writer() -> None:
    """Preserve an optional fourth identity without granting or rewriting access."""
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "config"
        for reader in (None, backup_reader()):
            content = state.render_s3_json(
                sample(), backup_identity=reader, service_identity=service_writer()
            ).encode()
            path.write_bytes(content)
            require(state.preserve_credentials(path, sample()) == sample())
            require(state.retained_service_writer(path, sample(), reader) == service_writer())
            require(path.read_bytes() == content)
    require("service-development" not in state.render_s3_json(sample()))


def test_service_writer_scope_rejected() -> None:
    """Reject legacy privileges and collisions with every existing credential value."""
    for actions in (["Admin"], ["Write:test-bucket"], ["Read:test-bucket/key"], ["List"]):
        writer = service_writer()
        writer["actions"] = actions
        rejects(lambda w=writer: state.validate_service_writer(w, sample(), backup_reader()))
    for value in ("ADMIN", "ADMIN_SECRET", "CLIENT", "CLIENT_SECRET", "BACKUP", "BACKUP_SECRET"):
        for field in ("accessKey", "secretKey"):
            writer = service_writer()
            writer["credentials"][0][field] = value
            rejects(lambda w=writer: state.validate_service_writer(w, sample(), backup_reader()))


def test_backup_reader_scope_rejected() -> None:
    """Deny wildcard, write, foreign, lock/probe and reused-reader credentials."""
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "config"
        for actions in (
            ["Admin"],
            ["Write:test-bucket"],
            ["Read:test-bucket", "List:test-bucket"],
            ["List:foreign", "Read:test-bucket/plane/terraform.tfstate"],
            ["List:test-bucket", "Read:test-bucket/*"],
            ["List:test-bucket", "Read:test-bucket/../terraform.tfstate"],
            ["List:test-bucket", "Read:test-bucket/selftest/main.tfstate"],
        ):
            policy = json.loads(state.render_s3_json(sample()))
            reader = backup_reader()
            reader["actions"] = actions
            policy["identities"].append(reader)
            path.write_text(json.dumps(policy))
            rejects(lambda: state.preserve_credentials(path, sample()))
        for access, secret in (("ADMIN", "BACKUP_SECRET"), ("BACKUP", "CLIENT_SECRET")):
            policy = json.loads(state.render_s3_json(sample()))
            reader = backup_reader()
            reader["credentials"] = [{"accessKey": access, "secretKey": secret}]
            policy["identities"].append(reader)
            path.write_text(json.dumps(policy))
            rejects(lambda: state.preserve_credentials(path, sample()))


def test_credentials_validation() -> None:
    """Reject malformed types, missing endpoints and render injection without leaks."""
    creds = sample()
    require("SECRET" not in repr(creds))
    for field, value in (
        ("secret_key", "bad\nsecret"),
        ("bucket", "*"),
        ("region", 'x"\n'),
        ("endpoint", "https://user:secret@example.invalid"),
        ("endpoint", "http://192.0.2.1"),
        ("access_key", None),
    ):
        message = rejects(lambda f=field, v=value: dataclasses.replace(creds, **{f: v}))
        require("bad\nsecret" not in message)
    data = dataclasses.asdict(creds)
    del data["endpoint"]
    rejects(lambda: state.credentials_from_mapping(data))
    rejects(lambda: state.credentials_from_mapping([]))


def test_failed_secret_reads() -> None:
    """Never include untrusted stderr, payload or exception details in errors."""
    for code, output in (
        (1, ""),
        (0, "[]"),
        (0, '{"data":{"data":null}}'),
        (0, '{"data":{"data":{"secret_key":"SENSITIVE"}}}'),
    ):

        def runner(
            _argv: list[str], *, result: tuple[int, str] = (code, output), **_kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess([], *result, "SENSITIVE")

        message = rejects(
            lambda: state.load_credentials_from_openbao("secret/test", runner=runner),
            state.SecretStoreReadError,
        )
        require("SENSITIVE" not in message)
    with patch.object(state.subprocess, "run", side_effect=OSError("SENSITIVE")):
        message = rejects(
            lambda: state.load_credentials_from_openbao("secret/test"), state.SecretStoreReadError
        )
        require("SENSITIVE" not in message)


def test_preserve_and_malformed() -> None:
    """Preserve all keys, reject malformed policy and fail closed on read denial."""
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "config"
        path.write_text(state.render_s3_json(sample()))
        changed = dataclasses.replace(sample(), secret_key=sample().secret_key + "NEW")
        require(state.preserve_credentials(path, changed).secret_key == sample().secret_key)
        before = path.read_bytes()
        require(state.preserve_credentials(path, changed, rotate=True) == changed)
        require(path.read_bytes() == before)
        for content in ("{}", "[]", "null", '{"identities":[]}'):
            path.write_text(content)
            rejects(lambda: state.preserve_credentials(path, changed))
            require(path.read_text() == content)
        with patch.object(Path, "read_text", side_effect=PermissionError("SENSITIVE")):
            message = rejects(lambda: state.preserve_credentials(path, changed))
            require("SENSITIVE" not in message)


def test_checksum_failure() -> None:
    """Reject altered executable and archive before touching installation target."""
    with tempfile.TemporaryDirectory() as temporary:
        source = Path(temporary) / "tampered"
        target = Path(temporary) / "installed"
        source.write_bytes(b"invalid release")
        for operation in (
            lambda: state.install_binary(binary_src=source, target=target),
            lambda: state.install_binary(archive_path=source, target=target),
        ):
            rejects(operation, state.ChecksumMismatchError)
            require(not target.exists())


def test_readiness() -> None:
    """Bound unavailable service checks and reject unrelated HTTP status."""
    rejects(
        lambda: state.wait_for_readiness(timeout=0.01, interval=0.002, http_getter=lambda _: 404),
        state.ReadinessTimeoutError,
    )
    state.wait_for_readiness(http_getter=lambda _: 403)
    rejects(lambda: state.wait_for_readiness(timeout=0))


def test_unsafe_paths() -> None:
    """Reject shell/systemd interpolation, traversal and existing symlinks."""
    for path in (
        Path("relative"),
        Path("/invalid/test%u"),
        Path("/invalid/x\ny"),
        Path("/invalid/a/../b"),
    ):
        rejects(lambda p=path: state.safe_path(p))
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "file"
        with patch.object(Path, "is_symlink", return_value=True):
            rejects(lambda: state.atomic_write_file(path, b"private", 0o600))
        require(not path.exists())


def test_atomic_metadata() -> None:
    """Unchanged content preserves inode and repairs mode without rewriting bytes."""
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "private"
        state.atomic_write_file(path, b"private", 0o600)
        inode = path.stat().st_ino
        path.chmod(0o644)
        require(not state.atomic_write_file(path, b"private", 0o600))
        require(path.stat().st_ino == inode)
        if os.name != "nt":
            require(stat.S_IMODE(path.stat().st_mode) == PRIVATE_MODE)
        with patch.object(state, "repair_metadata", wraps=state.repair_metadata) as repair:
            state.atomic_write_file(path, b"private", 0o600)
            require(repair.call_count == 1)
        require(not list(path.parent.glob(".private.*")))


def test_service_account_creation() -> None:
    """Missing service group and user are created in order before ownership lookup."""
    group = types.SimpleNamespace(gr_gid=123)
    user = types.SimpleNamespace(pw_uid=124, pw_gid=123)
    groups = types.SimpleNamespace(getgrnam=lambda _: group)
    users = types.SimpleNamespace(getpwnam=lambda _: user)
    with (
        patch.dict(sys.modules, {"grp": groups, "pwd": users}),
        patch.object(groups, "getgrnam", side_effect=[KeyError, group]),
        patch.object(users, "getpwnam", side_effect=[KeyError, user]),
        patch.object(state, "run_control", return_value=0) as run,
    ):
        require(state.ensure_service_account() == (124, 123))
        require(run.call_args_list[0].args[0][0] == "groupadd")
        require(run.call_args_list[1].args[0][0] == "useradd")
    with (
        patch.dict(sys.modules, {"grp": groups, "pwd": users}),
        patch.object(state, "run_control", return_value=0) as run,
    ):
        require(state.ensure_service_account() == (124, 123))
        require(run.call_count == 0)


def test_converge_idempotency() -> None:
    """Unchanged credentials/modes avoid restart; permissions are repaired every run."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        paths = state.StatePaths(
            root / "weed", root / "config" / "s3.json", root / "unit", root / "data", root / "logs"
        )
        paths.binary.write_bytes(b"offline executable")
        digest = hashlib.sha256(paths.binary.read_bytes()).hexdigest()
        calls: list[list[str]] = []

        def control(args: list[str]) -> int:
            calls.append(args)
            return 0

        with (
            patch.object(state, "SEAWEED_BINARY_SHA256", digest),
            patch.object(state, "ensure_service_account", return_value=(123, 124)),
            patch.object(state.os, "chown", create=True) as chown,
        ):
            first = state.converge(
                sample(), paths=paths, systemctl=control, http_getter=lambda _: 200
            )
            require(first["restarted"])
            paths.config.write_bytes(
                state.render_s3_json(
                    sample(), backup_identity=backup_reader(), service_identity=service_writer()
                ).encode()
            )
            config_bytes = paths.config.read_bytes()
            inode = paths.config.stat().st_ino
            paths.config.chmod(0o666)
            calls.clear()
            second = state.converge(
                dataclasses.replace(sample(), secret_key=sample().secret_key + "NEW"),
                paths=paths,
                systemctl=control,
                http_getter=lambda _: 200,
            )
            require(not second["config_changed"] and not second["restarted"])
            require(["restart", "seaweedfs"] not in calls)
            require(
                paths.config.read_bytes() == config_bytes and paths.config.stat().st_ino == inode
            )
            require(any(call.args == (paths.config, 0, 124) for call in chown.call_args_list))
            require(any(call.args == (paths.data, 123, 124) for call in chown.call_args_list))
            if os.name != "nt":
                require(stat.S_IMODE(paths.config.stat().st_mode) == CONFIG_MODE)
                require(stat.S_IMODE(paths.config.parent.stat().st_mode) == CONFIG_DIRECTORY_MODE)


def test_service_failure_and_policy() -> None:
    """Reject systemd errors and keep client permissions scoped to one bucket."""
    rejects(lambda: state.apply_service_state(lambda _: 1, restart=True, unit_changed=True))
    identities = json.loads(state.render_s3_json(sample()))["identities"]
    require(
        identities[1]["actions"]
        == [f"{a}:test-bucket" for a in ("Read", "Write", "List", "Tagging")]
    )
    unit = state.render_service_unit()
    for directive in (
        "User=seaweed",
        "Group=seaweed",
        "UMask=0077",
        "ProtectSystem=strict",
        "NoNewPrivileges=yes",
        "-ip.bind=127.0.0.1",
    ):
        require(directive in unit)


class RedirectReadinessServer(http.server.BaseHTTPRequestHandler):
    """Simulate an unrelated healthy page reached only through a redirect."""

    def do_GET(self) -> None:
        """Redirect the root; succeeding at the other path must not prove readiness."""
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/unrelated")
        else:
            self.send_response(200)
        self.end_headers()

    def log_message(self, _format: str, *_args: object) -> None:
        """Suppress local fixture request noise."""


def test_readiness_rejects_redirect() -> None:
    """Exercise the real HTTP opener against an offline loopback redirect server."""
    with http.server.HTTPServer(("127.0.0.1", 0), RedirectReadinessServer) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}"
            rejects(
                lambda: state.wait_for_readiness(endpoint, timeout=0.05, interval=0.01),
                state.ReadinessTimeoutError,
            )
        finally:
            server.shutdown()
            worker.join(timeout=1)
        require(not worker.is_alive())


def test_preserve_rejects_nonregular_file() -> None:
    """Never read a special file; on Linux additionally exercise a real FIFO inode."""
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "existing"
        if hasattr(os, "mkfifo"):
            os.mkfifo(path, 0o600)
        else:
            path.mkdir()
        with patch.object(Path, "read_text", side_effect=AssertionError("must not read")) as read:
            message = rejects(lambda: state.preserve_credentials(path, sample()))
            require("regular file" in message)
            require(read.call_count == 0)


def run_all_selftests() -> int:
    """Run portable offline regressions without pytest or live infrastructure."""
    tests = [value for name, value in globals().items() if name.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"{len(tests)} state tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(run_all_selftests())
