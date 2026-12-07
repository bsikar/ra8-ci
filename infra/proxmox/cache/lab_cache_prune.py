#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Bounded-quota LRU and TTL eviction for lab emulator cache and HIL artifacts."""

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
DEFAULT_HIL_DIR = Path("/var/lib/ra8-lab/hil-artifacts")
DEFAULT_EMU_QUOTA_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_HIL_QUOTA_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_HIL_TTL_SECONDS = 24 * 3600
DEFAULT_STAGING_MAX_AGE_SECONDS = 3600
HIL_STAMP_PARTS = 3
NS_PER_SECOND = 1_000_000_000
SELFTEST_EMU_BYTES = 1000
SELFTEST_EMU_QUOTA = 2300
SELFTEST_HIL_QUOTA = 700
SELFTEST_HIL_TTL = 1000
SELFTEST_NOW = 10000.0


@dataclasses.dataclass(frozen=True)
class CacheEntry:
    """One logical cache unit evicted atomically."""

    name: str
    size_bytes: int
    last_used_ns: int
    files: tuple[Path, ...]
    dirs: tuple[Path, ...] = ()


def _check(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def _cleanup_stale_dir(
    directory: Path, max_age_seconds: int, now_s: float, *, dry_run: bool
) -> int:
    if not directory.is_dir():
        return 0
    removed = 0
    cutoff = now_s - max_age_seconds
    for item in directory.iterdir():
        try:
            if item.stat().st_mtime < cutoff:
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
        if item.name.startswith(".") or not item.is_file():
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
        if stamp.is_file():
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
    if not lru_dir.is_dir():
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
    if not emu_dir.is_dir():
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


def _collect_hil_bundles(hil_dir: Path) -> tuple[list[CacheEntry], int]:
    """Collect `<run_id>/<sha>/<board>` bundles with size and LRU/TTL timestamp."""
    bundles: list[CacheEntry] = []
    lru_dir = hil_dir / ".lru"
    total_bytes = 0
    for run_dir in hil_dir.iterdir():
        if run_dir.name.startswith(".") or not run_dir.is_dir():
            continue
        for sha_dir in run_dir.iterdir():
            if not sha_dir.is_dir():
                continue
            for board_dir in sha_dir.iterdir():
                if not board_dir.is_dir():
                    continue
                files = [p for p in board_dir.iterdir() if p.is_file()]
                size = sum(p.stat().st_size for p in files)
                mtimes = [p.stat().st_mtime_ns for p in files] or [board_dir.stat().st_mtime_ns]
                stamp = lru_dir / f"{run_dir.name}__{sha_dir.name}__{board_dir.name}.stamp"
                if stamp.is_file():
                    mtimes.append(stamp.stat().st_mtime_ns)
                    files.append(stamp)
                total_bytes += size
                bundles.append(
                    CacheEntry(
                        name=f"{run_dir.name}/{sha_dir.name}/{board_dir.name}",
                        size_bytes=size,
                        last_used_ns=max(mtimes),
                        files=tuple(files),
                        dirs=(board_dir,),
                    )
                )
    return (bundles, total_bytes)


def _prune_empty_hil_dirs(hil_dir: Path, *, dry_run: bool) -> None:
    if dry_run:
        return
    for run_dir in list(hil_dir.iterdir()):
        if run_dir.name.startswith(".") or not run_dir.is_dir():
            continue
        for sha_dir in list(run_dir.iterdir()):
            if sha_dir.is_dir() and not any(sha_dir.iterdir()):
                sha_dir.rmdir()
        if not any(run_dir.iterdir()):
            run_dir.rmdir()


def _prune_orphan_hil_stamps(hil_dir: Path, active_names: set[str], *, dry_run: bool) -> int:
    lru_dir = hil_dir / ".lru"
    if not lru_dir.is_dir():
        return 0
    removed = 0
    for stamp in lru_dir.iterdir():
        if not stamp.name.endswith(".stamp"):
            continue
        parts = stamp.name[:-6].split("__")
        bundle_name = "/".join(parts)
        if len(parts) != HIL_STAMP_PARTS or bundle_name not in active_names:
            if not dry_run:
                stamp.unlink(missing_ok=True)
            removed += 1
    return removed


def _delete_bundle(bundle: CacheEntry, *, dry_run: bool) -> None:
    if dry_run:
        return
    for directory in bundle.dirs:
        shutil.rmtree(directory, ignore_errors=True)
    for file_path in bundle.files:
        file_path.unlink(missing_ok=True)


@dataclasses.dataclass(frozen=True)
class HilPrunePolicy:
    """Retention bounds for HIL artifacts."""

    ttl_seconds: int = DEFAULT_HIL_TTL_SECONDS
    quota_bytes: int = DEFAULT_HIL_QUOTA_BYTES
    staging_max_age_seconds: int = DEFAULT_STAGING_MAX_AGE_SECONDS


def prune_hil_artifacts(
    hil_dir: Path,
    policy: HilPrunePolicy | None = None,
    *,
    now_s: float | None = None,
    dry_run: bool = False,
) -> dict[str, object]:
    """Expire HIL bundles past TTL, then enforce bounded LRU quota."""
    if not hil_dir.is_dir():
        return {"expired": [], "evicted": [], "remaining_bytes": 0, "stale_removed": 0}
    now = time.time() if now_s is None else now_s
    cfg = policy or HilPrunePolicy()
    stale_removed = _cleanup_stale_dir(
        hil_dir / ".staging", cfg.staging_max_age_seconds, now, dry_run=dry_run
    )
    bundles, total_bytes = _collect_hil_bundles(hil_dir)
    cutoff_ns = int((now - cfg.ttl_seconds) * NS_PER_SECOND)

    expired: list[str] = []
    surviving: list[CacheEntry] = []
    for bundle in sorted(bundles, key=lambda item: (item.last_used_ns, item.name)):
        if bundle.last_used_ns < cutoff_ns:
            _delete_bundle(bundle, dry_run=dry_run)
            total_bytes -= bundle.size_bytes
            expired.append(bundle.name)
        else:
            surviving.append(bundle)

    evicted: list[str] = []
    kept_names: set[str] = set()
    for bundle in surviving:
        if total_bytes > cfg.quota_bytes:
            _delete_bundle(bundle, dry_run=dry_run)
            total_bytes -= bundle.size_bytes
            evicted.append(bundle.name)
        else:
            kept_names.add(bundle.name)

    _prune_orphan_hil_stamps(hil_dir, kept_names, dry_run=dry_run)
    _prune_empty_hil_dirs(hil_dir, dry_run=dry_run)
    return {
        "expired": expired,
        "evicted": evicted,
        "remaining_bytes": total_bytes,
        "stale_removed": stale_removed,
    }


def _write_emu_entry(emu_dir: Path, key: str, size: int, mtime_s: float) -> None:
    bin_path = emu_dir / f"{key}.bin"
    sha_path = emu_dir / f"{key}.sha256"
    stamp_path = emu_dir / ".lru" / f"{key}.stamp"
    bin_path.write_bytes(b"X" * size)
    sha_path.write_text(f"{'a' * 64}  {key}.bin\n", encoding="utf-8")
    stamp_path.write_text("", encoding="utf-8")
    for path in (bin_path, sha_path, stamp_path):
        os.utime(path, (mtime_s, mtime_s))


def _selftest_emu_lru() -> None:
    with tempfile.TemporaryDirectory(prefix="ra8-prune-emu-") as tmp:
        emu_dir = Path(tmp)
        (emu_dir / ".lru").mkdir()
        (emu_dir / ".staging").mkdir()
        stale = emu_dir / ".staging" / "abandoned.part"
        stale.write_bytes(b"123")
        os.utime(stale, (100.0, 100.0))

        _write_emu_entry(emu_dir, "1111111a-x86_64-0.17.0-aaaa1111", SELFTEST_EMU_BYTES, 1000.0)
        _write_emu_entry(emu_dir, "2222222b-x86_64-0.17.0-bbbb2222", SELFTEST_EMU_BYTES, 1100.0)
        _write_emu_entry(emu_dir, "3333333c-x86_64-0.17.0-cccc3333", SELFTEST_EMU_BYTES, 1200.0)
        os.utime(emu_dir / ".lru" / "1111111a-x86_64-0.17.0-aaaa1111.stamp", (1300.0, 1300.0))

        res = prune_emu_cache(emu_dir, quota_bytes=SELFTEST_EMU_QUOTA, now_s=5000.0)
        _check(res["evicted"] == ["2222222b-x86_64-0.17.0-bbbb2222"], str(res))
        _check(res["stale_removed"] == 1, str(res))
        _check(not (emu_dir / "2222222b-x86_64-0.17.0-bbbb2222.bin").exists(), "bin remained")
        _check(not (emu_dir / "2222222b-x86_64-0.17.0-bbbb2222.sha256").exists(), "sha remained")
        _check((emu_dir / "1111111a-x86_64-0.17.0-aaaa1111.bin").exists(), "hit entry evicted")
        _check((emu_dir / "3333333c-x86_64-0.17.0-cccc3333.bin").exists(), "newest entry evicted")


def _selftest_hil_ttl_and_quota() -> None:
    with tempfile.TemporaryDirectory(prefix="ra8-prune-hil-") as tmp:
        hil_dir = Path(tmp)
        for run_id, ts, size in (
            ("run-expired", 100.0, 500),
            ("run-old", 9500.0, 600),
            ("run-new", 9900.0, 600),
        ):
            bdir = hil_dir / run_id / "abcdef12" / "ek-ra8d2"
            bdir.mkdir(parents=True)
            elf = bdir / "blink.elf"
            elf.write_bytes(b"E" * size)
            os.utime(elf, (ts, ts))

        res = prune_hil_artifacts(
            hil_dir,
            HilPrunePolicy(ttl_seconds=SELFTEST_HIL_TTL, quota_bytes=SELFTEST_HIL_QUOTA),
            now_s=SELFTEST_NOW,
        )
        _check(res["expired"] == ["run-expired/abcdef12/ek-ra8d2"], str(res))
        _check(res["evicted"] == ["run-old/abcdef12/ek-ra8d2"], str(res))
        _check(not (hil_dir / "run-expired").exists(), "expired run still present")
        _check(not (hil_dir / "run-old").exists(), "evicted run still present")
        _check((hil_dir / "run-new" / "abcdef12" / "ek-ra8d2" / "blink.elf").is_file(), "kept")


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
        store = lab_artifact_server.CacheStore(emu_dir, root / "hil")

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


def selftest() -> int:
    """Verify hit-time LRU order, quota enforcement, TTL expiry, and staging cleanup."""
    _selftest_emu_lru()
    _selftest_hil_ttl_and_quota()
    _selftest_http_lru_roundtrip()
    print("lab_cache_prune.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for scheduled lab cache pruning."""
    parser = argparse.ArgumentParser(description="Prune lab emulator cache and HIL artifacts")
    parser.add_argument("--emu-cache-dir", type=Path, default=DEFAULT_EMU_DIR)
    parser.add_argument("--hil-artifacts-dir", type=Path, default=DEFAULT_HIL_DIR)
    parser.add_argument("--emu-quota-bytes", type=int, default=DEFAULT_EMU_QUOTA_BYTES)
    parser.add_argument("--hil-quota-bytes", type=int, default=DEFAULT_HIL_QUOTA_BYTES)
    parser.add_argument("--hil-ttl-seconds", type=int, default=DEFAULT_HIL_TTL_SECONDS)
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
    hil_res = prune_hil_artifacts(
        args.hil_artifacts_dir,
        HilPrunePolicy(
            ttl_seconds=args.hil_ttl_seconds,
            quota_bytes=args.hil_quota_bytes,
            staging_max_age_seconds=args.staging_max_age,
        ),
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps({"emu_cache": emu_res, "hil_artifacts": hil_res}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
