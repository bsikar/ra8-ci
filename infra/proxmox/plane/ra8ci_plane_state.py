#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Converge a pinned SeaweedFS state service using protected runtime input."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

SEAWEED_VERSION = "4.50"
# GitHub release asset digest: /repos/seaweedfs/seaweedfs/releases/tags/4.50.
SEAWEED_ARCHIVE_SHA256 = "8fc88061421a74d1cd486d1cd9dc5874d6495f9ed17fed8fa677bb16bd195b07"
# Observed executable, independently constrained by the verified release archive.
SEAWEED_BINARY_SHA256 = "0c6d5539b58357d8a1cceb098dc6f086e8aa2f50c1d1072c7442618e6130fb25"
DEFAULT_WEED_BIN = Path("/usr/local/bin/weed")
DEFAULT_CONFIG_PATH = Path("/etc/seaweedfs/s3.json")
DEFAULT_DATA_DIR = Path("/var/lib/seaweedfs")
DEFAULT_LOG_DIR = Path("/var/lib/seaweedfs/logs")
DEFAULT_SERVICE_PATH = Path("/etc/systemd/system/seaweedfs.service")
DEFAULT_SERVICE_USER = "seaweed"
DEFAULT_SERVICE_GROUP = "seaweed"
DEFAULT_BUCKET = "ra8ci-plane-tfstate"
DEFAULT_REGION = "us-east-1"
DEFAULT_LOOPBACK_ENDPOINT = "http://127.0.0.1:3900"
READY_CODES = (200, 403)
MAX_BACKUP_KEYS = 64


class StateStoreError(Exception):
    """A sanitized operational failure suitable for terminal output."""


class ChecksumMismatchError(StateStoreError):
    """Release integrity verification failed."""


class SecretStoreReadError(StateStoreError):
    """Secret storage failed; no fallback or rotation is permitted."""


class ReadinessTimeoutError(StateStoreError):
    """The bounded S3 readiness deadline expired."""


class ProbeAssertionError(StateStoreError):
    """A required verification property failed."""


class ConfigError(StateStoreError):
    """Runtime input or filesystem safety validation failed."""


def validate_endpoint(endpoint: str) -> None:
    """Reject credentials, URL suffixes and unsafe transports before rendering."""
    parsed = urllib.parse.urlsplit(endpoint)
    local_http = parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
    if (
        not re.fullmatch(r"https?://[A-Za-z0-9.:-]+", endpoint)
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or not (local_http or parsed.scheme == "https")
    ):
        msg = "endpoint must be a plain HTTPS origin or loopback HTTP origin"
        raise ConfigError(msg)
    try:
        port = parsed.port
    except ValueError:
        msg = "invalid endpoint port"
        raise ConfigError(msg) from None
    if port is not None and port == 0:
        msg = "invalid endpoint port"
        raise ConfigError(msg)


@dataclasses.dataclass(frozen=True, repr=False)
class Credentials:
    """Validated runtime credentials; repr deliberately exposes no fields."""

    admin_access_key: str
    admin_secret_key: str
    access_key: str
    secret_key: str
    bucket: str = DEFAULT_BUCKET
    region: str = DEFAULT_REGION
    endpoint: str = DEFAULT_LOOPBACK_ENDPOINT

    def __post_init__(self) -> None:
        """Validate strings before they can enter curl, HCL or policy text."""
        for value in (
            self.admin_access_key,
            self.admin_secret_key,
            self.access_key,
            self.secret_key,
        ):
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_+/=.-]{1,256}", value):
                msg = "credential fields must contain supported nonempty printable tokens"
                raise ConfigError(msg)
        if (
            not isinstance(self.bucket, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket)
            or ".." in self.bucket
        ):
            msg = "invalid bucket name"
            raise ConfigError(msg)
        if not isinstance(self.region, str) or not re.fullmatch(r"[a-z0-9-]{1,64}", self.region):
            msg = "invalid region"
            raise ConfigError(msg)
        if not isinstance(self.endpoint, str):
            msg = "invalid endpoint"
            raise ConfigError(msg)
        validate_endpoint(self.endpoint)


def safe_path(path: Path) -> None:
    """Require an absolute path without symlink components or render injection."""
    if (
        not (path.is_absolute() or path.as_posix().startswith("/"))
        or ".." in path.parts
        or not re.fullmatch(r"[A-Za-z0-9_./:\\-]+", str(path))
    ):
        msg = "unsafe filesystem path"
        raise ConfigError(msg)
    for part in (path, *path.parents):
        if part.is_symlink():
            msg = "symlink filesystem targets are forbidden"
            raise ConfigError(msg)


def hash_file(path: Path) -> str:
    """Hash only a regular nonsymlink input file."""
    safe_path(path)
    if not path.is_file():
        msg = "checksum input must be a regular file"
        raise ConfigError(msg)
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def verify_file_sha256(path: Path, expected: str) -> None:
    """Fail closed before installation or execution if the digest differs."""
    if hash_file(path) != expected.lower():
        msg = "SHA-256 mismatch"
        raise ChecksumMismatchError(msg)


def repair_metadata(path: Path, mode: int, owner: tuple[int, int] | None) -> bool:
    """Repair modes and ownership even when file content is unchanged."""
    safe_path(path)
    info = path.stat()
    changed = stat.S_IMODE(info.st_mode) != mode
    if changed:
        path.chmod(mode)
    if owner is not None and (info.st_uid, info.st_gid) != owner:
        os.chown(path, *owner)
        changed = True
    return changed


def ensure_directory(
    path: Path, mode: int = 0o700, *, owner: tuple[int, int] | None = None
) -> bool:
    """Reject unsafe targets and repair managed directory permissions."""
    safe_path(path)
    created = not path.exists()
    path.mkdir(parents=True, mode=mode, exist_ok=True)
    if not path.is_dir():
        msg = "managed directory is not a directory"
        raise ConfigError(msg)
    return repair_metadata(path, mode, owner) or created


def atomic_write_file(
    path: Path, content: bytes, mode: int, *, owner: tuple[int, int] | None = None
) -> bool:
    """Create private temporary files, fsync, and replace; preserve unchanged inode."""
    safe_path(path)
    if path.exists() and not path.is_file():
        msg = "managed file is not regular"
        raise ConfigError(msg)
    if path.exists() and path.read_bytes() == content:
        repair_metadata(path, mode, owner)
        return False
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        repair_metadata(temporary, mode, owner)
        safe_path(path)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return True


def install_binary(
    *,
    archive_path: Path | None = None,
    binary_src: Path | None = None,
    target: Path = DEFAULT_WEED_BIN,
) -> None:
    """Install only a verified release archive or independently pinned executable."""
    if binary_src is not None:
        verify_file_sha256(binary_src, SEAWEED_BINARY_SHA256)
        atomic_write_file(target, binary_src.read_bytes(), 0o755)
        return
    if archive_path is None:
        msg = "supply the official pinned linux_amd64.tar.gz archive"
        raise ConfigError(msg)
    verify_file_sha256(archive_path, SEAWEED_ARCHIVE_SHA256)
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            member = archive.getmember("weed")
            if not member.isfile():
                msg = "release executable is not a regular archive member"
                raise ConfigError(msg)
            source = archive.extractfile(member)
            if source is None:
                msg = "release executable missing"
                raise ConfigError(msg)
            with source:
                content = source.read()
    except (tarfile.TarError, KeyError, OSError):
        msg = "invalid release archive"
        raise ConfigError(msg) from None
    if hashlib.sha256(content).hexdigest() != SEAWEED_BINARY_SHA256:
        msg = "SHA-256 mismatch for release executable"
        raise ChecksumMismatchError(msg)
    atomic_write_file(target, content, 0o755)


def check_file_mode_0600(path: Path) -> None:
    """Require caller-owned private input before reading credential bytes."""
    safe_path(path)
    info = path.lstat()
    wrong_owner = hasattr(os, "geteuid") and info.st_uid != os.geteuid()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or wrong_owner:
        msg = "credential input must be a caller-owned regular mode-0600 file"
        raise ConfigError(msg)


def credentials_from_mapping(data: object) -> Credentials:
    """Require every runtime field; never infer a missing secret or endpoint."""
    fields = (
        "admin_access_key",
        "admin_secret_key",
        "access_key",
        "secret_key",
        "bucket",
        "region",
        "endpoint",
    )
    if not isinstance(data, dict) or any(field not in data for field in fields):
        msg = "missing required credential fields"
        raise ConfigError(msg)
    return Credentials(**{field: data[field] for field in fields})


def load_credentials_file(path: Path) -> Credentials:
    """Load strict JSON input without permissive fallback on malformed content."""
    try:
        check_file_mode_0600(path)
        return credentials_from_mapping(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        msg = "cannot read valid protected credential input"
        raise ConfigError(msg) from None


def load_credentials_from_openbao(
    path: str, *, runner: Callable[..., subprocess.CompletedProcess[str]] | None = None
) -> Credentials:
    """Bound secret-store reads and suppress arbitrary CLI output on failure."""
    if not re.fullmatch(r"[A-Za-z0-9_/-]+", path) or path.startswith("-"):
        msg = "invalid secret storage path"
        raise SecretStoreReadError(msg)
    execute = runner or subprocess.run
    try:
        proc = execute(
            ["bao", "kv", "get", "-format=json", path],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            msg = "OpenBao read failed"
            raise SecretStoreReadError(msg)
        return credentials_from_mapping(json.loads(proc.stdout)["data"]["data"])
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, ConfigError):
        msg = "OpenBao read failed or returned malformed credentials"
        raise SecretStoreReadError(msg) from None


def reader_check(condition: bool) -> None:
    """Reject reader policy errors without echoing credentials or policy contents."""
    if not condition:
        msg = "backup reader requires distinct credentials and exact read-only state grants"
        raise ConfigError(msg)


def validate_backup_reader(reader: object, creds: Credentials) -> dict:
    """Accept one distinct reader with bucket listing and exact non-probe state reads."""
    reader_check(isinstance(reader, dict) and set(reader) == {"name", "credentials", "actions"})
    pairs, actions = reader["credentials"], reader["actions"]
    reader_check(isinstance(pairs, list) and len(pairs) == 1 and isinstance(actions, list))
    pair = pairs[0]
    reader_check(isinstance(pair, dict) and set(pair) == {"accessKey", "secretKey"})
    dataclasses.replace(creds, access_key=pair["accessKey"], secret_key=pair["secretKey"])
    reader_check(pair["accessKey"] not in (creds.admin_access_key, creds.access_key))
    reader_check(pair["secretKey"] not in (creds.admin_secret_key, creds.secret_key))
    prefix = f"Read:{creds.bucket}/"
    reader_check(all(isinstance(action, str) for action in actions))
    keys = sorted(action[len(prefix) :] for action in actions if action.startswith(prefix))
    reader_check(0 < len(keys) <= MAX_BACKUP_KEYS and len(set(keys)) == len(keys))
    for key in keys:
        reader_check(
            bool(re.fullmatch(r"[A-Za-z0-9_./-]{1,512}\.tfstate", key))
            and all(part not in ("", ".", "..") for part in key.split("/"))
            and not re.search(r"probe|selftest|tflock", key, re.IGNORECASE)
        )
    expected = {
        "name": "backup-plane",
        "credentials": pairs,
        "actions": [f"List:{creds.bucket}", *[prefix + key for key in keys]],
    }
    reader_check(reader == expected)
    return reader


def retained_backup_reader(path: Path, creds: Credentials) -> dict | None:
    """Read only an already-provisioned policy; do not create or rotate reader access."""
    safe_path(path)
    try:
        reader_check(stat.S_ISREG(path.lstat().st_mode))
        policy = json.loads(path.read_text(encoding="utf-8"))
        readers = [row for row in policy["identities"] if row["name"] == "backup-plane"]
        reader_check(len(readers) <= 1)
        return validate_backup_reader(readers[0], creds) if readers else None
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError):
        msg = "cannot read a valid existing backup reader policy"
        raise ConfigError(msg) from None


def validate_service_writer(writer: object, creds: Credentials, backup: dict | None) -> dict:
    """Preserve one policy-only identity; grant no legacy bucket permissions."""

    def check(condition: bool) -> None:
        if not condition:
            msg = "service writer requires distinct credentials and no legacy grants"
            raise ConfigError(msg)

    check(isinstance(writer, dict) and set(writer) == {"name", "credentials", "actions"})
    check(writer["name"] == "service-development" and writer["actions"] == [])
    pairs = writer["credentials"]
    check(isinstance(pairs, list) and len(pairs) == 1 and isinstance(pairs[0], dict))
    pair = pairs[0]
    check(set(pair) == {"accessKey", "secretKey"})
    dataclasses.replace(creds, access_key=pair["accessKey"], secret_key=pair["secretKey"])
    existing = {creds.admin_access_key, creds.admin_secret_key, creds.access_key, creds.secret_key}
    if backup is not None:
        validate_backup_reader(backup, creds)
        existing.update(backup["credentials"][0].values())
    check(pair["accessKey"] != pair["secretKey"])
    check(not existing.intersection(pair.values()))
    return writer


def retained_service_writer(path: Path, creds: Credentials, backup: dict | None) -> dict | None:
    """Read a separately provisioned identity, never create or repair its policy."""
    safe_path(path)
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            msg = "service identity configuration must be regular"
            raise ConfigError(msg)
        current = json.loads(path.read_text(encoding="utf-8"))
        writers = [row for row in current["identities"] if row["name"] == "service-development"]
        if len(writers) > 1:
            msg = "duplicate service identity"
            raise ConfigError(msg)
        return validate_service_writer(writers[0], creds, backup) if writers else None
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        msg = "cannot read valid existing service identity"
        raise ConfigError(msg) from None


def render_s3_json(
    creds: Credentials, *, backup_identity: dict | None = None, service_identity: dict | None = None
) -> str:
    """Render bucket-scoped client policy and a separate administrative identity."""
    identities = []
    for name, access, secret, actions in (
        (
            "admin",
            creds.admin_access_key,
            creds.admin_secret_key,
            ["Admin", "Read", "Write", "List", "Tagging"],
        ),
        (
            "tofu-plane",
            creds.access_key,
            creds.secret_key,
            [f"{action}:{creds.bucket}" for action in ("Read", "Write", "List", "Tagging")],
        ),
    ):
        identities.append(
            {
                "name": name,
                "credentials": [{"accessKey": access, "secretKey": secret}],
                "actions": actions,
            }
        )
    if backup_identity is not None:
        identities.append(validate_backup_reader(backup_identity, creds))
    if service_identity is not None:
        identities.append(validate_service_writer(service_identity, creds, backup_identity))
    return json.dumps({"identities": identities}, indent=2) + "\n"


def preserve_credentials(
    config_path: Path, candidate: Credentials, *, rotate: bool = False
) -> Credentials:
    """Reject malformed existing policy instead of silently rotating credentials."""
    safe_path(config_path)
    try:
        if not stat.S_ISREG(config_path.lstat().st_mode):
            msg = "existing S3 identity configuration must be a regular file"
            raise ConfigError(msg)
        content = config_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return candidate
    except OSError:
        msg = "cannot read existing S3 identity configuration"
        raise ConfigError(msg) from None
    try:
        current = json.loads(content)
        identities = {item["name"]: item for item in current["identities"]}
        admin = identities["admin"]["credentials"][0]
        client = identities["tofu-plane"]["credentials"][0]
        preserved = dataclasses.replace(
            candidate,
            admin_access_key=admin["accessKey"],
            admin_secret_key=admin["secretKey"],
            access_key=client["accessKey"],
            secret_key=client["secretKey"],
        )
        expected = render_s3_json(
            preserved,
            backup_identity=identities.get("backup-plane"),
            service_identity=identities.get("service-development"),
        )
        if json.loads(expected) != current:
            msg = "existing S3 identity policy requires explicit migration"
            raise ConfigError(msg)
    except (ValueError, KeyError, TypeError, IndexError):
        msg = "existing S3 identity configuration is malformed"
        raise ConfigError(msg) from None
    return candidate if rotate else preserved


@dataclasses.dataclass(frozen=True)
class StatePaths:
    """Managed absolute paths; callers must keep ancestors root-controlled."""

    binary: Path = DEFAULT_WEED_BIN
    config: Path = DEFAULT_CONFIG_PATH
    service: Path = DEFAULT_SERVICE_PATH
    data: Path = DEFAULT_DATA_DIR
    logs: Path = DEFAULT_LOG_DIR


DEFAULT_PATHS = StatePaths()


def render_service_unit(paths: StatePaths = DEFAULT_PATHS) -> str:
    """Render loopback-only service arguments after rejecting systemd injection."""
    for path in dataclasses.astuple(paths):
        safe_path(path)
    return f"""# SPDX-License-Identifier: MIT
[Unit]
Description=SeaweedFS S3 state store
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=seaweed
Group=seaweed
ExecStart={paths.binary.as_posix()} -logdir={paths.logs.as_posix()} \
 server -dir={paths.data.as_posix()} \
 -ip=127.0.0.1 -ip.bind=127.0.0.1 -master.port=9333 \
 -volume.port=8080 -volume.max=4 -filer -filer.port=8888 \
 -s3 -s3.port=3900 -s3.config={paths.config.as_posix()}
Restart=on-failure
RestartSec=5s
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths={paths.data.as_posix()} {paths.logs.as_posix()}
MemoryMax=768M

[Install]
WantedBy=multi-user.target
"""


def run_control(args: list[str]) -> int:
    """Run a bounded administrative command without echoing subprocess output."""
    try:
        return subprocess.run(args, capture_output=True, check=False, timeout=30).returncode  # noqa: S603 -- internal fixed administrative argv
    except (OSError, subprocess.TimeoutExpired):
        msg = "service administration command failed"
        raise ConfigError(msg) from None


def ensure_service_account() -> tuple[int, int]:
    """Create a system group/user before resolving service directory ownership."""
    import grp  # noqa: PLC0415 -- Linux-only ownership backend; portable offline imports
    import pwd  # noqa: PLC0415 -- Linux-only ownership backend; portable offline imports

    try:
        group = grp.getgrnam(DEFAULT_SERVICE_GROUP)
    except KeyError:
        if run_control(["groupadd", "--system", DEFAULT_SERVICE_GROUP]) != 0:
            msg = "cannot create service group"
            raise ConfigError(msg) from None
        group = grp.getgrnam(DEFAULT_SERVICE_GROUP)
    try:
        user = pwd.getpwnam(DEFAULT_SERVICE_USER)
    except KeyError:
        command = [
            "useradd",
            "--system",
            "--gid",
            DEFAULT_SERVICE_GROUP,
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            DEFAULT_SERVICE_USER,
        ]
        if run_control(command) != 0:
            msg = "cannot create service user"
            raise ConfigError(msg) from None
        user = pwd.getpwnam(DEFAULT_SERVICE_USER)
    if user.pw_gid != group.gr_gid or user.pw_uid == 0:
        msg = "existing service account requires explicit migration"
        raise ConfigError(msg)
    return user.pw_uid, group.gr_gid


class NoReadinessRedirect(urllib.request.HTTPRedirectHandler):
    """Keep readiness on the requested S3 origin and path."""

    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        """Return no replacement request so redirects become HTTP errors."""
        return


def wait_for_readiness(
    endpoint: str = DEFAULT_LOOPBACK_ENDPOINT,
    *,
    timeout: float = 40.0,
    interval: float = 1.0,
    http_getter: Callable[[str], int] | None = None,
) -> None:
    """Require an S3 response before a monotonic deadline; reject redirect readiness."""
    validate_endpoint(endpoint)
    if timeout <= 0 or interval <= 0:
        msg = "readiness timeout and interval must be positive"
        raise ConfigError(msg)
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoReadinessRedirect())
    while (remaining := deadline - time.monotonic()) > 0:
        if http_getter is not None:
            code = http_getter(endpoint + "/")
        else:
            try:
                with opener.open(endpoint + "/", timeout=min(interval, remaining)) as response:
                    code = response.status
            except urllib.error.HTTPError as error:
                code = error.code
            except (OSError, urllib.error.URLError):
                code = 0
        if code in READY_CODES:
            return
        time.sleep(min(interval, max(0, deadline - time.monotonic())))
    msg = "state store did not become ready before deadline"
    raise ReadinessTimeoutError(msg)


def apply_service_state(
    ctl: Callable[[list[str]], int], *, restart: bool, unit_changed: bool
) -> None:
    """Check every service mutation and only restart when required."""
    commands = ([["daemon-reload"]] if unit_changed else []) + [["enable", "seaweedfs"]]
    if restart:
        commands.append(["restart", "seaweedfs"])
    for command in commands:
        if ctl(command) != 0:
            msg = "systemd service operation failed"
            raise ConfigError(msg)


def converge(
    creds: Credentials,
    *,
    paths: StatePaths = DEFAULT_PATHS,
    rotate_credentials: bool = False,
    systemctl: Callable[[list[str]], int] | None = None,
    http_getter: Callable[[str], int] | None = None,
) -> dict[str, bool]:
    """Preserve existing identities, repair metadata, and wait for actual readiness."""
    for path in dataclasses.astuple(paths):
        safe_path(path)
    verify_file_sha256(paths.binary, SEAWEED_BINARY_SHA256)
    effective = preserve_credentials(paths.config, creds, rotate=rotate_credentials)
    uid, gid = ensure_service_account()
    ensure_directory(paths.data, owner=(uid, gid))
    ensure_directory(paths.logs, owner=(uid, gid))
    ensure_directory(paths.config.parent, mode=0o750, owner=(0, gid))
    backup = retained_backup_reader(paths.config, effective)
    content = render_s3_json(
        effective,
        backup_identity=backup,
        service_identity=retained_service_writer(paths.config, effective, backup),
    )
    config_changed = atomic_write_file(paths.config, content.encode(), 0o640, owner=(0, gid))
    unit_changed = atomic_write_file(
        paths.service, render_service_unit(paths).encode(), 0o644, owner=(0, 0)
    )
    ctl = systemctl or (lambda args: run_control(["systemctl", *args]))
    restarted = config_changed or unit_changed or ctl(["is-active", "seaweedfs"]) != 0
    apply_service_state(ctl, restart=restarted, unit_changed=unit_changed)
    wait_for_readiness(DEFAULT_LOOPBACK_ENDPOINT, http_getter=http_getter)
    return {"config_changed": config_changed, "unit_changed": unit_changed, "restarted": restarted}


def _expect_state_error(
    exc_type: type[Exception],
    func: Callable[..., object],
    *args: object,
    **kwargs: object,
) -> None:
    """Assert that calling ``func`` raises ``exc_type``."""
    try:
        func(*args, **kwargs)
    except exc_type:
        return
    msg = f"expected {exc_type.__name__}"
    raise AssertionError(msg)


def _run_selftest() -> int:
    """Exercise endpoint, bucket, path, atomic write, and readiness guards offline."""
    validate_endpoint("http://127.0.0.1:8333")
    validate_endpoint("https://s3.example.test:8443")
    for bad in (
        "http://s3.example.test:8333",
        "http://127.0.0.1:0",
        "https://s3.example.test:0",
        "https://s3.example.test:70000",
        "https://user:pass@s3.example.test",
    ):
        _expect_state_error(ConfigError, validate_endpoint, bad)

    sample_adm = f"adm-{os.getpid()}"
    sample_usr = f"usr-{os.getpid()}"
    creds = Credentials(
        admin_access_key="adm-key",
        admin_secret_key=sample_adm,
        access_key="usr-key",
        secret_key=sample_usr,
        bucket="ra8-state",
        region="us-east-1",
        endpoint="http://127.0.0.1:8333",
    )
    if sample_adm in repr(creds) or sample_usr in repr(creds):
        msg = "Credentials repr must not expose secret fields"
        raise AssertionError(msg)
    _expect_state_error(
        ConfigError,
        Credentials,
        admin_access_key="adm-key",
        admin_secret_key=sample_adm,
        access_key="usr-key",
        secret_key=sample_usr,
        bucket="ra8..bad",
    )
    _expect_state_error(ConfigError, install_binary)

    with tempfile.TemporaryDirectory(prefix="ra8-plane-state-selftest-") as tmp:
        root = Path(tmp)
        target = root / "s3.json"
        payload = render_s3_json(creds).encode("utf-8")
        if not atomic_write_file(target, payload, 0o600):
            msg = "initial atomic_write_file must report changed=True"
            raise AssertionError(msg)
        if atomic_write_file(target, payload, 0o600):
            msg = "idempotent atomic_write_file must report changed=False"
            raise AssertionError(msg)
        link = root / "link.json"
        link.symlink_to(target)
        _expect_state_error(ConfigError, safe_path, link)

    wait_for_readiness(
        "http://127.0.0.1:8333",
        timeout=0.05,
        interval=0.01,
        http_getter=lambda _url: 200,
    )
    _expect_state_error(
        ReadinessTimeoutError,
        wait_for_readiness,
        "http://127.0.0.1:8333",
        timeout=0.02,
        interval=0.01,
        http_getter=lambda _url: 503,
    )
    _expect_state_error(
        ConfigError,
        wait_for_readiness,
        "http://127.0.0.1:8333",
        timeout=0.0,
        interval=0.01,
        http_getter=lambda _url: 200,
    )
    print("ra8ci_plane_state selftest: PASS")
    return 0


def main() -> int:
    """Reject unsupported operations and print only sanitized operational errors."""
    if sys.argv[1:] == ["--selftest"]:
        return _run_selftest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["install-binary", "converge", "check"])
    parser.add_argument("--credentials-file", type=Path)
    parser.add_argument("--openbao-path")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "install-binary":
            install_binary(archive_path=args.archive, binary_src=args.binary)
        else:
            if bool(args.credentials_file) == bool(args.openbao_path):
                parser.error("supply exactly one protected credential source")
            creds = (
                load_credentials_file(args.credentials_file)
                if args.credentials_file
                else load_credentials_from_openbao(args.openbao_path)
            )
            if args.command == "converge":
                print(json.dumps(converge(creds)))
            else:
                print("credential input valid")
    except StateStoreError as error:
        print(str(error), file=sys.stderr)
        return 1
    except OSError:
        print("filesystem operation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
