#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Bounded-quota LRU eviction for lab emulator cache."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from pathlib import Path

DEFAULT_EMU_DIR = Path("/var/lib/ra8-lab/emu-cache")
DEFAULT_EMU_QUOTA_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_STAGING_MAX_AGE_SECONDS = 3600
SELFTEST_EMU_BYTES = 1000
SELFTEST_EMU_QUOTA = 2300


@dataclasses.dataclass(frozen=True)
class CacheEntry:
    """One logical cache unit evicted atomically."""

    name: str
    size_bytes: int
    last_used_ns: int
    files: tuple[Path, ...]


def _check(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def _cleanup_stale_dir(
    directory: Path, max_age_seconds: int, now_s: float, *, dry_run: bool
) -> int:
    if directory.is_symlink() or not directory.is_dir():
        return 0
    removed = 0
    cutoff = now_s - max_age_seconds
    for item in directory.iterdir():
        try:
            if item.lstat().st_mtime < cutoff:
                if not dry_run:
                    if item.is_dir() and not item.is_symlink():
                        shutil.rmtree(item)
                    else:
                        item.unlink(missing_ok=True)
                removed += 1
        except FileNotFoundError:
            continue
    return removed


def _collect_emu_entries(emu_dir: Path) -> tuple[list[CacheEntry], int]:
    """Group `<key>.bin`, `<key>.sha256`, and `.lru/<key>.stamp` into LRU units."""
    by_key: dict[str, list[Path]] = {}
    for item in emu_dir.iterdir():
        if item.name.startswith(".") or item.is_symlink() or not item.is_file():
            continue
        if item.name.endswith(".bin"):
            key = item.name[:-4]
        elif item.name.endswith(".sha256"):
            key = item.name[:-7]
        else:
            continue
        by_key.setdefault(key, []).append(item)

    entries: list[CacheEntry] = []
    lru_dir = emu_dir / ".lru"
    total_bytes = 0
    for key, files in by_key.items():
        stamp = lru_dir / f"{key}.stamp"
        tracked = list(files)
        mtimes = [f.stat().st_mtime_ns for f in files]
        if not stamp.is_symlink() and stamp.is_file():
            tracked.append(stamp)
            mtimes.append(stamp.stat().st_mtime_ns)
        size = sum(f.stat().st_size for f in files)
        total_bytes += size
        entries.append(
            CacheEntry(
                name=key,
                size_bytes=size,
                last_used_ns=max(mtimes),
                files=tuple(tracked),
            )
        )
    return (entries, total_bytes)


def _prune_orphan_emu_stamps(emu_dir: Path, active_keys: set[str], *, dry_run: bool) -> int:
    lru_dir = emu_dir / ".lru"
    if lru_dir.is_symlink() or not lru_dir.is_dir():
        return 0
    removed = 0
    for stamp in lru_dir.iterdir():
        if not stamp.name.endswith(".stamp"):
            continue
        key = stamp.name[:-6]
        if key not in active_keys:
            if not dry_run:
                stamp.unlink(missing_ok=True)
            removed += 1
    return removed


def prune_emu_cache(
    emu_dir: Path,
    quota_bytes: int,
    staging_max_age_seconds: int = DEFAULT_STAGING_MAX_AGE_SECONDS,
    now_s: float | None = None,
    *,
    dry_run: bool = False,
) -> dict[str, object]:
    """Enforce bounded LRU quota on `/emu-cache/`, deleting whole key bundles."""
    if emu_dir.is_symlink() or not emu_dir.is_dir():
        return {"evicted": [], "remaining_bytes": 0, "stale_removed": 0, "orphans_removed": 0}
    now = time.time() if now_s is None else now_s
    stale_removed = _cleanup_stale_dir(
        emu_dir / ".staging", staging_max_age_seconds, now, dry_run=dry_run
    )
    stale_removed += _cleanup_stale_dir(
        emu_dir / ".tmp", staging_max_age_seconds, now, dry_run=dry_run
    )
    entries, total_bytes = _collect_emu_entries(emu_dir)
    active_keys = {entry.name for entry in entries}
    orphans_removed = _prune_orphan_emu_stamps(emu_dir, active_keys, dry_run=dry_run)

    evicted: list[str] = []
    entries.sort(key=lambda item: (item.last_used_ns, item.name))
    for entry in entries:
        if total_bytes <= quota_bytes:
            break
        if not dry_run:
            for path in entry.files:
                path.unlink(missing_ok=True)
        total_bytes -= entry.size_bytes
        evicted.append(entry.name)
    return {
        "evicted": evicted,
        "remaining_bytes": total_bytes,
        "stale_removed": stale_removed,
        "orphans_removed": orphans_removed,
    }


def _selftest_emu_lru() -> None:
    with tempfile.TemporaryDirectory(prefix="ra8-lru-emu-") as tmp:
        emu_dir = Path(tmp) / "emu-cache"
        (emu_dir / ".lru").mkdir(parents=True)
        (emu_dir / ".staging").mkdir()
        (emu_dir / ".staging" / "stale.tmp").write_bytes(b"123")
        os.utime(emu_dir / ".staging" / "stale.tmp", (1, 1))
        (emu_dir / ".lru" / "orphan.stamp").write_text("")

        def write_entry(name: str, mtime: float) -> None:
            bin_path = emu_dir / f"{name}.bin"
            sha_path = emu_dir / f"{name}.sha256"
            stamp_path = emu_dir / ".lru" / f"{name}.stamp"
            bin_path.write_bytes(b"x" * SELFTEST_EMU_BYTES)
            sha_path.write_text("0" * 64 + f"  {name}.bin\n")
            stamp_path.write_text("")
            os.utime(bin_path, (mtime, mtime))
            os.utime(sha_path, (mtime, mtime))
            os.utime(stamp_path, (mtime, mtime))

        write_entry("key-old", 1000)
        write_entry("key-hit", 1100)
        write_entry("key-new", 1200)
        os.utime(emu_dir / ".lru" / "key-hit.stamp", (1500, 1500))

        res = prune_emu_cache(emu_dir, quota_bytes=SELFTEST_EMU_QUOTA, now_s=10000.0)
        _check(res["evicted"] == ["key-old"], f"unexpected evicted: {res}")
        _check(res["stale_removed"] == 1, f"expected stale_removed=1: {res}")
        _check(res["orphans_removed"] == 1, f"expected orphans_removed=1: {res}")
        _check(not (emu_dir / "key-old.bin").exists(), "evicted key-old.bin remained")
        _check((emu_dir / "key-hit.bin").is_file(), "key-hit.bin must survive due to stamp")
        _check((emu_dir / "key-new.bin").is_file(), "key-new.bin must survive")


def _http_put(port: int, path: str, body: bytes) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("PUT", path, body=body, headers={"Content-Length": str(len(body))})
        return conn.getresponse().status
    finally:
        conn.close()


def _http_get(port: int, path: str) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def _selftest_http_lru_roundtrip() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import lab_artifact_server  # noqa: PLC0415 -- selftest-only cross-module check

    with tempfile.TemporaryDirectory(prefix="ra8-lru-http-") as tmp:
        root = Path(tmp)
        emu_dir = root / "emu"
        store = lab_artifact_server.CacheStore(emu_dir)

        class _Handler(lab_artifact_server.LabArtifactHandler):
            pass

        _Handler.store = store
        srv = lab_artifact_server.ThreadingArtifactServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            keys = [
                "aaaa1111-x86_64-0.17.0-1111aaaa",
                "bbbb2222-x86_64-0.17.0-2222bbbb",
                "cccc3333-x86_64-0.17.0-3333cccc",
            ]
            for idx, key in enumerate(keys):
                blob = bytes([65 + idx]) * SELFTEST_EMU_BYTES
                sha = hashlib.sha256(blob).hexdigest()
                _check(
                    _http_put(port, f"/emu-cache/{key}.bin", blob) == HTTPStatus.CREATED, "PUT bin"
                )
                _check(
                    _http_put(port, f"/emu-cache/{key}.sha256", f"{sha}  {key}.bin\n".encode())
                    == HTTPStatus.CREATED,
                    "PUT sha",
                )
                time.sleep(0.02)
            _check(_http_get(port, f"/emu-cache/{keys[0]}.bin") == HTTPStatus.OK, "GET hit A")
            res = prune_emu_cache(emu_dir, quota_bytes=SELFTEST_EMU_QUOTA)
            _check(res["evicted"] == [keys[1]], f"expected B evicted, got {res}")
            _check((emu_dir / f"{keys[0]}.bin").is_file(), "hit entry A must survive")
            _check((emu_dir / f"{keys[2]}.bin").is_file(), "newest entry C must survive")
        finally:
            srv.shutdown()
            srv.server_close()


def _selftest_symlink_safety() -> None:
    """Verify dangling symlinks in .staging are pruned and symlinked dirs/files skipped."""
    with tempfile.TemporaryDirectory(prefix="ra8-lru-symlink-") as tmp:
        root = Path(tmp)
        emu_dir = root / "emu-cache"
        staging = emu_dir / ".staging"
        staging.mkdir(parents=True)
        dangling = staging / "dangling.part"
        dangling.symlink_to(root / "does-not-exist")
        outside = root / "outside.bin"
        outside.write_bytes(b"keep-outside")
        (emu_dir / "linked.bin").symlink_to(outside)

        res = prune_emu_cache(
            emu_dir,
            quota_bytes=0,
            staging_max_age_seconds=0,
            now_s=time.time() + 10.0,
        )
        _check(not dangling.is_symlink(), "stale dangling symlink must be removed")
        _check(res["stale_removed"] == 1, f"expected 1 stale symlink removed, got {res}")
        _check(outside.read_bytes() == b"keep-outside", "external symlink target must remain")
        _check((emu_dir / "linked.bin").is_symlink(), "symlinked cache file must be skipped")


def selftest() -> int:
    """Verify hit-time LRU order, quota enforcement, and staging cleanup."""
    _selftest_emu_lru()
    _selftest_symlink_safety()
    _selftest_http_lru_roundtrip()
    print("lab_cache_prune.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for scheduled lab cache pruning."""
    parser = argparse.ArgumentParser(description="Prune lab emulator cache")
    parser.add_argument("--emu-cache-dir", type=Path, default=DEFAULT_EMU_DIR)
    parser.add_argument("--emu-quota-bytes", type=int, default=DEFAULT_EMU_QUOTA_BYTES)
    parser.add_argument("--staging-max-age", type=int, default=DEFAULT_STAGING_MAX_AGE_SECONDS)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    emu_res = prune_emu_cache(
        args.emu_cache_dir,
        args.emu_quota_bytes,
        staging_max_age_seconds=args.staging_max_age,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps({"emu_cache": emu_res}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
