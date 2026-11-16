"""Small Linux root descriptor/journal helpers. No CLI, network or import I/O."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Self

PRIVATE_DIRECTORY = 0o700
PRIVATE_FILE = 0o600


def require(ok: bool, message: str) -> None:
    """Raise before any dependent operation when a contract predicate fails."""
    if not ok:
        raise ValueError(message)


def encode(value: object) -> bytes:
    """Use one canonical JSON encoding for all byte and authority bindings."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha(raw: bytes) -> str:
    """Hash bytes without retaining command output or secret material."""
    return hashlib.sha256(raw).hexdigest()


def digest(value: object) -> str:
    """Bind structured inputs through their canonical JSON bytes."""
    return sha(encode(value))


def identity(fd: int) -> list:
    """Include Linux mount identity as well as device and inode."""
    s = os.fstat(fd)
    # Mount ID distinguishes a same-device bind/replacement mount.
    lines = Path("/proc/self/fdinfo/" + str(fd)).read_text().splitlines()
    mount = next(x.split(":", 1)[1].strip() for x in lines if x.startswith("mnt_id:"))
    return [s.st_dev, s.st_ino, mount]


class Directory:
    """Walk absolute paths using openat O_NOFOLLOW; pin every ancestor."""

    def __init__(self, path: str | Path, owner: int = 0, private: bool = False) -> None:
        """Acquire protected descriptors and release partial acquisition on failure."""
        require(
            os.name == "posix" and os.geteuid() == 0 and Path("/proc/self/fdinfo").is_dir(),
            "Linux root required",
        )
        path = Path(path)
        require(path.is_absolute() and ".." not in path.parts, "absolute canonical path")
        self.path, self.owner, self.private = path, owner, private
        self.fds, self.ids = [], []
        try:
            fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self.fds.append(fd)
            parts = path.parts[1:]
            for part in parts:
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                self.fds.append(fd)
            for i, fd in enumerate(self.fds):
                s = os.fstat(fd)
                last = i == len(self.fds) - 1
                require(
                    s.st_uid == (owner if last else 0) and not s.st_mode & 0o022,
                    "unsafe directory owner/write permissions",
                )
                if last and private:
                    require(stat.S_IMODE(s.st_mode) == PRIVATE_DIRECTORY, "private directory mode")
                self.ids.append(identity(fd))
        except BaseException:
            self.close()
            raise

    @property
    def fd(self) -> int:
        """Return the pinned final directory descriptor."""
        return self.fds[-1]

    def validate(self) -> None:
        """Reopen the entire ancestry and reject inode or mount replacement."""
        with Directory(self.path, self.owner, self.private) as fresh:
            require(self.ids == fresh.ids, "directory/ancestor/mount replacement")

    def read(self, name: str) -> bytes:
        """Read a single root-private regular file without following links."""
        require("/" not in name and name not in ("", ".", ".."), "single input name")
        self.validate()
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        try:
            s = os.fstat(fd)
            require(
                stat.S_ISREG(s.st_mode)
                and s.st_uid == 0
                and stat.S_IMODE(s.st_mode) == PRIVATE_FILE
                and s.st_nlink == 1,
                "protected regular input",
            )
            with os.fdopen(os.dup(fd), "rb") as f:
                raw = f.read()
            end = os.fstat(fd)
            require(
                (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
                == (end.st_dev, end.st_ino, end.st_size, end.st_mtime_ns, end.st_ctime_ns),
                "input changed while reading",
            )
            require(
                os.stat(name, dir_fd=self.fd, follow_symlinks=False).st_ino == s.st_ino,
                "input replaced",
            )
            self.validate()
            return raw
        finally:
            os.close(fd)

    def create(self, name: str, raw: bytes) -> None:
        """Create one non-replaceable journal entry and sync file before directory."""
        require("/" not in name and name not in ("", ".", ".."), "single journal name")
        self.validate()
        fd = os.open(
            name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.fd
        )
        try:
            with os.fdopen(os.dup(fd), "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
        finally:
            os.close(fd)
        os.fsync(self.fd)
        self.validate()

    def mkdir(self, name: str) -> Directory:
        """Reserve one exclusive transaction directory and sync its parent."""
        require("/" not in name and name not in ("", ".", ".."), "single directory name")
        self.validate()
        os.mkdir(name, 0o700, dir_fd=self.fd)
        child = Directory(self.path / name, private=True)
        os.fsync(child.fd)
        os.fsync(self.fd)
        self.validate()
        return child

    def publish(self, name: str, raw: bytes, admit: Callable[[], float]) -> float:
        """Sync pending evidence before an immediately authorized no-replace publication.

        The atomic rename is the receipt commit authorization point. A failed
        prepare/admission leaves pending evidence, never a published receipt.
        A syscall or directory-sync error is UNKNOWN; callers must not fabricate
        an accepted handoff from retained status strings after an exception.
        """
        require("/" not in name and name not in ("", ".", ".."), "single receipt name")
        pending = name + ".pending"
        self.create(pending, raw)
        require(self.read(pending) == raw, "prepared receipt bytes changed")
        rename = ctypes.CDLL(None, use_errno=True).renameat2
        rename.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        rename.restype = ctypes.c_int
        source, target = os.fsencode(pending), os.fsencode(name)
        descriptor = self.fd
        self.validate()
        admitted = admit()
        result = rename(descriptor, source, descriptor, target, 1)  # RENAME_NOREPLACE
        if result != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), name)
        os.fsync(descriptor)
        return admitted

    def ownership(self, uid: int, gid: int, mode: int, before: Callable[[], None]) -> None:
        # before must check package/input/deadline AND actual dataset/mount continuity.
        """Apply nonrecursive ownership through the pinned directory descriptor."""
        self.validate()
        before()
        os.fchown(self.fd, uid, gid)
        self.owner = uid
        self.validate()
        before()
        os.fchmod(self.fd, mode)
        os.fsync(self.fd)
        self.validate()

    def close(self) -> None:
        """Release only descriptors owned by this object."""
        for fd in reversed(self.fds):
            os.close(fd)
        self.fds = []

    def __enter__(self) -> Self:
        """Retain descriptors throughout the guarded operation."""
        return self

    def __exit__(self, *args: object) -> None:
        """Release descriptors without deleting any transaction evidence."""
        self.close()
