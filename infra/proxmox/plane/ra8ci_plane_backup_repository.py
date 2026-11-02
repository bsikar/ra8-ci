"""Mount-identity checks, scoped advisory locking and conservative UTC retention."""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import shutil
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from ra8ci_plane_backup_source import Config, private_path, require
from ra8ci_plane_state import safe_path

DAILY_KEEP = 14
WEEKLY_KEEP = 8
POINT_PATTERN = r"point-(\d{8}T\d{6}Z)-[a-f0-9]{32}"
ALLOWED_FILES = {"state.age", "weekly.age", "receipt.json"}
RECEIPT_LIMIT = 4096


@dataclasses.dataclass(frozen=True)
class Mount:
    """Kernel identity, not merely a pathname that could fall back to local disk."""

    target: Path
    source: str
    filesystem: str
    root: str
    identity: str
    device: int
    writable: bool


def unescape(value: str) -> str:
    """Decode the octal escapes used in proc mountinfo, without shell interpretation."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def read_mounts() -> list[Mount]:
    """Read this process's mount namespace and reject malformed mountinfo."""
    result = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        before, after = line.split(" - ")
        fields, superfields = before.split(), after.split()
        major, minor = (int(v) for v in fields[2].split(":"))
        result.append(
            Mount(
                Path(unescape(fields[4])),
                unescape(superfields[1]),
                superfields[0],
                unescape(fields[3]),
                fields[0],
                os.makedev(major, minor),
                "rw" in fields[5].split(",") and "rw" in superfields[2].split(","),
            )
        )
    require(result, "empty mount namespace")
    return result


class MountGuard:
    """Pin the approved mount ID throughout a job; reject remounts and child mounts."""

    def __init__(self, config: Config, reader: Callable[[], list[Mount]] = read_mounts) -> None:
        """The reader seam permits offline mount disappearance and replacement tests."""
        self.config, self.reader = config, reader
        self.pinned: Mount | None = None

    def check(self) -> None:
        """Revalidate before writes/deletion and require the repository's device to match."""
        config = self.config
        safe_path(config.mountpoint)
        safe_path(config.repository)
        entries = self.reader()
        matches = [m for m in entries if m.target == config.mountpoint]
        require(len(matches) == 1, "approved mount missing or ambiguous")
        mount = matches[0]
        require(
            (mount.source, mount.filesystem, mount.root)
            == (config.mount_source, config.mount_fs, config.mount_root),
            "mount identity mismatch",
        )
        require(mount.writable, "backup mount is read-only")
        require(config.repository.stat().st_dev == mount.device, "repository device mismatch")
        require(
            not any(
                config.mountpoint in m.target.parents
                and (
                    m.target == config.repository
                    or m.target in config.repository.parents
                    or config.repository in m.target.parents
                )
                for m in entries
            ),
            "nested repository mount denied",
        )
        require(self.pinned is None or mount == self.pinned, "backup mount changed during run")
        private_path(config.repository, directory=True)
        self.pinned = mount


@contextmanager
def job_lock(repository: Path) -> Iterator[None]:
    """Lock exactly this repository with a persistent inode, never stale-file deletion."""
    path = repository / ".backup.lock"
    safe_path(path)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        private_path(path)
        lock_fd(fd)
        yield
    finally:
        os.close(fd)


def lock_fd(fd: int) -> None:
    """Take a nonblocking kernel lock; close releases it after errors or interruption."""
    if os.name == "nt":
        import msvcrt  # noqa: PLC0415 -- portable offline tests on Windows

        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0")
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            require(condition=False, message="backup already running")
    else:
        import fcntl  # noqa: PLC0415 -- deployment backend is Linux

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            require(condition=False, message="backup already running")


def digest(path: Path) -> str:
    """Hash regular private artifacts only, refusing symlink substitution."""
    private_path(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sync_directory(path: Path) -> None:
    """Require durable directory metadata on the deployed Linux filesystem."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_private(path: Path, data: bytes) -> None:
    """Create exclusively and sync content; never replace an existing successful file."""
    safe_path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def copy_weekly(source: Path, target: Path) -> None:
    """Make a full independent ciphertext copy, never a hardlink or symbolic promotion."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with source.open("rb") as incoming, os.fdopen(fd, "wb") as outgoing:
        shutil.copyfileobj(incoming, outgoing)
        outgoing.flush()
        os.fsync(outgoing.fileno())


@dataclasses.dataclass(frozen=True)
class Point:
    """Validated owned point with a UTC daily date and optional independent weekly copy."""

    path: Path
    created: dt.datetime
    weekly: bool
    checksum: str

    @property
    def week(self) -> tuple[int, int]:
        """Use ISO year and week, including the year-boundary crossover."""
        calendar = self.created.isocalendar()
        return calendar.year, calendar.week


def read_point(path: Path, series: str) -> Point:
    """Validate ownership, fixed children, receipt and every ciphertext before retention."""
    private_path(path, directory=True)
    match = re.fullmatch(POINT_PATTERN, path.name)
    require(match, "unrecognized recovery point")
    private_path(path / "receipt.json")
    require((path / "receipt.json").stat().st_size <= RECEIPT_LIMIT, "oversized point receipt")
    receipt = json.loads((path / "receipt.json").read_bytes())
    require(
        isinstance(receipt, dict)
        and set(receipt) == {"schema", "series", "created", "sha256", "weekly"},
        "invalid point receipt",
    )
    require(receipt["schema"] == 1 and receipt["series"] == series, "foreign recovery point")
    created = dt.datetime.strptime(match[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.UTC)
    require(receipt["created"] == created.isoformat(), "point date mismatch")
    require(type(receipt["weekly"]) is bool, "invalid weekly designation")
    names = {child.name for child in path.iterdir()}
    expected = ALLOWED_FILES if receipt["weekly"] else ALLOWED_FILES - {"weekly.age"}
    require(names == expected, "unsafe recovery point children")
    require(digest(path / "state.age") == receipt["sha256"], "ciphertext checksum mismatch")
    if receipt["weekly"]:
        require(digest(path / "weekly.age") == receipt["sha256"], "weekly checksum mismatch")
        require(
            (path / "weekly.age").stat().st_ino != (path / "state.age").stat().st_ino,
            "weekly copy must be independent",
        )
    return Point(path, created, receipt["weekly"], receipt["sha256"])


def inventory(repository: Path, series: str) -> list[Point]:
    """Never traverse unknown directories; unexpected or partial artifacts stop the job."""
    result = []
    for path in repository.iterdir():
        if path.name == ".backup.lock":
            private_path(path)
        else:
            result.append(read_point(path, series))
    result.sort(key=lambda point: (point.created, point.path.name))
    require(len({p.created.date() for p in result}) == len(result), "duplicate daily points")
    weekly = [p.week for p in result if p.weekly]
    require(len(set(weekly)) == len(weekly), "duplicate weekly points")
    return result


def expired(points: list[Point]) -> list[Point]:
    """Keep 14 successful UTC dates and eight independent successful ISO weekly points."""
    daily = {point.path for point in points[-DAILY_KEEP:]}
    weekly = {point.path for point in [p for p in points if p.weekly][-WEEKLY_KEEP:]}
    return [point for point in points if point.path not in daily | weekly]


def retain(guard: MountGuard, points: list[Point]) -> None:
    """Prune only fully validated owned directories after a successful publication."""
    for point in expired(points):
        guard.check()
        require(point.path.parent == guard.config.repository, "deletion outside repository")
        require(
            read_point(point.path, guard.config.series) == point, "point changed before deletion"
        )
        for name in sorted(ALLOWED_FILES):
            child = point.path / name
            if child.exists():
                guard.check()
                private_path(child)
                child.unlink()
        point.path.rmdir()
    sync_directory(guard.config.repository)
