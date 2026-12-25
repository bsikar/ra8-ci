#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Local HTTP LRU emulator binary cache backend for lab Nginx."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import http.server
import io
import json
import os
import posixpath
import re
import shutil
import socketserver
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from http import HTTPStatus
from pathlib import Path
from typing import BinaryIO

EMU_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,199}$")
TMP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,199}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

DEFAULT_EMU_DIR = Path("/var/lib/ra8-lab/emu-cache")
DEFAULT_PORT = 8081
DEFAULT_MAX_UPLOAD_BYTES = 256 * 1024 * 1024
STREAM_CHUNK_BYTES = 256 * 1024
MIN_KEY_DASHES = 3
TMP_PATH_SEGMENTS = 2
SIDECAR_PAIR_TOKENS = 2
SELFTEST_PAYLOAD_BYTES = 4096
SELFTEST_SLEEP_SECONDS = 0.02
HTTP_TIMEOUT_SECONDS = 5
MAX_CHUNK_TRAILERS = 64


class RequestError(Exception):
    """HTTP error mapped directly to status code and plain message."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        """Store HTTP status and message."""
        super().__init__(message)
        self.status = status
        self.message = message


def _raise_req(status: HTTPStatus, message: str) -> None:
    raise RequestError(status, message)


def _check(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def _clean_rel_parts(raw_path: str, prefix: str) -> list[str] | None:
    """Return validated relative path segments under `prefix`, or None if outside."""
    parsed = urllib.parse.urlsplit(raw_path).path
    if "%" in raw_path or "\x00" in raw_path:
        parsed = urllib.parse.unquote(parsed)
    if "\x00" in parsed or "\\" in parsed:
        _raise_req(HTTPStatus.BAD_REQUEST, "invalid path characters")
    if parsed == prefix.rstrip("/"):
        return []
    if not parsed.startswith(prefix):
        return None
    rel = parsed[len(prefix) :]
    if not rel:
        return []
    parts = rel.split("/")
    for idx, part in enumerate(parts):
        if part in ("", ".", ".."):
            if idx == len(parts) - 1 and part == "" and len(parts) > 1:
                continue
            _raise_req(HTTPStatus.BAD_REQUEST, "invalid path segment")
    if parts and parts[-1] == "":
        parts.pop()
    return parts


def parse_emu_target(parts: list[str]) -> tuple[str, str, str]:
    """Classify `/emu-cache/` path segments as (`kind`, `key`, `filename`)."""
    if not parts:
        return ("index", "", "")
    if len(parts) == TMP_PATH_SEGMENTS and parts[0] == ".tmp":
        if not TMP_NAME_RE.fullmatch(parts[1]):
            _raise_req(HTTPStatus.BAD_REQUEST, "invalid temporary staging name")
        return ("tmp", "", parts[1])
    if len(parts) != 1:
        _raise_req(HTTPStatus.BAD_REQUEST, "emulator cache paths must be flat")
    name = parts[0]
    if name.startswith("."):
        _raise_req(HTTPStatus.FORBIDDEN, "reserved path")
    for suffix, kind in ((".bin", "bin"), (".sha256", "sha256")):
        if name.endswith(suffix):
            key = name[: -len(suffix)]
            if not EMU_KEY_RE.fullmatch(key) or key.count("-") < MIN_KEY_DASHES:
                _raise_req(HTTPStatus.BAD_REQUEST, "invalid emulator cache key")
            return (kind, key, name)
    _raise_req(HTTPStatus.BAD_REQUEST, "emulator cache files must end with .bin or .sha256")
    return ("", "", "")


def parse_sha256_sidecar(raw: bytes, expected_name: str) -> str:
    """Validate and extract the SHA-256 hex digest from a `<digest>  <file>` sidecar."""
    text = raw.decode("utf-8", errors="strict").strip()
    tokens = text.split()
    if len(tokens) != SIDECAR_PAIR_TOKENS:
        _raise_req(HTTPStatus.BAD_REQUEST, "invalid sha256 sidecar format")
    digest, filename = tokens[0].lower(), tokens[1]
    if not HEX64_RE.fullmatch(digest):
        _raise_req(HTTPStatus.BAD_REQUEST, "invalid sha256 digest in sidecar")
    if Path(filename).name != expected_name:
        _raise_req(HTTPStatus.BAD_REQUEST, "sha256 sidecar filename mismatch")
    return digest


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of `path`."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(STREAM_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def touch_stamp(stamp_dir: Path, stamp_name: str) -> None:
    """Atomically update or create LRU mtime stamp file without following symlinks."""
    stamp_dir.mkdir(parents=True, exist_ok=True)
    stamp_path = stamp_dir / stamp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(stamp_path, flags, 0o644)
    except OSError as exc:
        msg = f"cannot update LRU stamp {stamp_name}"
        raise RequestError(HTTPStatus.INTERNAL_SERVER_ERROR, msg) from exc
    try:
        os.utime(fd, None)
    finally:
        os.close(fd)


def _copy_exact(stream: BinaryIO, out: BinaryIO, remaining: int) -> None:
    while remaining > 0:
        chunk = stream.read(min(STREAM_CHUNK_BYTES, remaining))
        if not chunk:
            _raise_req(HTTPStatus.BAD_REQUEST, "truncated request body")
        out.write(chunk)
        remaining -= len(chunk)


def _copy_chunked(stream: BinaryIO, out: BinaryIO, max_bytes: int) -> None:
    total = 0
    while True:
        size_line = stream.readline(128)
        if not size_line:
            _raise_req(HTTPStatus.BAD_REQUEST, "truncated chunked body")
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_token, 16)
        except ValueError as exc:
            msg = "invalid chunk size"
            raise RequestError(HTTPStatus.BAD_REQUEST, msg) from exc
        if chunk_len < 0 or total + chunk_len > max_bytes:
            _raise_req(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "payload exceeds configured size limit")
        if chunk_len == 0:
            for _ in range(MAX_CHUNK_TRAILERS + 1):
                if stream.readline(1024) in (b"\r\n", b"\n", b""):
                    return
            _raise_req(HTTPStatus.BAD_REQUEST, "too many chunked trailer lines")
        _copy_exact(stream, out, chunk_len)
        total += chunk_len
        if stream.readline(4) not in (b"\r\n", b"\n"):
            _raise_req(HTTPStatus.BAD_REQUEST, "malformed chunk terminator")


def stage_stream(staging_dir: Path, stream: BinaryIO, length: int | None, max_bytes: int) -> Path:
    """Stream request payload into a private staging file within `max_bytes`."""
    staging_dir.mkdir(parents=True, exist_ok=True)
    if length is not None and length < 0:
        _raise_req(HTTPStatus.BAD_REQUEST, "negative content length")
    if length is not None and length > max_bytes:
        _raise_req(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "payload exceeds configured size limit")
    fd, tmp_name = tempfile.mkstemp(prefix="stage-", dir=staging_dir)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out:
            if length is None:
                _copy_chunked(stream, out, max_bytes)
            else:
                _copy_exact(stream, out, length)
            out.flush()
            os.fsync(out.fileno())
        tmp_path.chmod(0o644)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


class CacheStore:
    """Thread-safe atomic storage for `/emu-cache/`."""

    def __init__(
        self,
        emu_dir: Path,
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
        *,
        read_only: bool = False,
    ) -> None:
        """Initialize store directories and lock."""
        self.emu_dir = emu_dir.resolve()
        self.max_upload_bytes = max_upload_bytes
        self.read_only = read_only
        self._lock = threading.Lock()
        (self.emu_dir / ".staging").mkdir(parents=True, exist_ok=True)
        (self.emu_dir / ".lru").mkdir(parents=True, exist_ok=True)

    def _verify_sidecar_against_payload(
        self,
        sidecar_path: Path,
        payload_path: Path,
        expected_name: str,
    ) -> str:
        digest = parse_sha256_sidecar(sidecar_path.read_bytes(), expected_name)
        if not payload_path.is_file():
            _raise_req(
                HTTPStatus.UNPROCESSABLE_ENTITY, f"missing payload for sidecar {expected_name}"
            )
        actual = sha256_file(payload_path)
        if actual != digest:
            _raise_req(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                f"sha256 mismatch for {expected_name}: sidecar {digest} != actual {actual}",
            )
        return digest

    def emu_index(self) -> bytes:
        """Return JSON inventory of cached emulator keys and sizes."""
        entries: list[dict[str, object]] = []
        with self._lock:
            for item in sorted(self.emu_dir.iterdir()):
                if (
                    item.name.startswith(".")
                    or not item.is_file()
                    or not item.name.endswith(".bin")
                ):
                    continue
                key = item.name[:-4]
                if not EMU_KEY_RE.fullmatch(key):
                    continue
                sha_path = self.emu_dir / f"{key}.sha256"
                stamp_path = self.emu_dir / ".lru" / f"{key}.stamp"
                stat = item.stat()
                last_used = stamp_path.stat().st_mtime if stamp_path.is_file() else stat.st_mtime
                entries.append(
                    {
                        "key": key,
                        "size_bytes": stat.st_size,
                        "has_sha256": sha_path.is_file(),
                        "last_used_epoch": round(last_used, 3),
                    }
                )
        return (json.dumps({"entries": entries}, indent=2) + "\n").encode("utf-8")

    def get_emu_file(self, parts: list[str]) -> tuple[Path, bool]:
        """Resolve an emulator cache file read and refresh LRU stamp on `.bin` hit."""
        kind, key, filename = parse_emu_target(parts)
        if kind not in ("bin", "sha256"):
            _raise_req(HTTPStatus.NOT_FOUND, "not found")
        target = self.emu_dir / filename
        if not target.is_file():
            _raise_req(HTTPStatus.NOT_FOUND, "not found")
        lru_updated = False
        if kind == "bin":
            with self._lock:
                touch_stamp(self.emu_dir / ".lru", f"{key}.stamp")
            lru_updated = True
        return (target, lru_updated)

    def put_emu_file(self, parts: list[str], stream: BinaryIO, length: int | None) -> HTTPStatus:
        """Atomically write `.bin`, `.sha256`, or `.tmp/<file>` into `/emu-cache/`."""
        kind, key, filename = parse_emu_target(parts)
        if kind == "index":
            _raise_req(HTTPStatus.METHOD_NOT_ALLOWED, "cannot PUT index")
        if kind == "tmp":
            tmp_dir = self.emu_dir / ".tmp"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            staged = stage_stream(self.emu_dir / ".staging", stream, length, self.max_upload_bytes)
            dest = tmp_dir / filename
            existed = dest.exists()
            staged.replace(dest)
            return HTTPStatus.NO_CONTENT if existed else HTTPStatus.CREATED

        staged = stage_stream(self.emu_dir / ".staging", stream, length, self.max_upload_bytes)
        dest = self.emu_dir / filename
        try:
            if kind == "sha256":
                self._verify_sidecar_against_payload(
                    staged, self.emu_dir / f"{key}.bin", f"{key}.bin"
                )
            with self._lock:
                existed = dest.exists()
                staged.replace(dest)
                touch_stamp(self.emu_dir / ".lru", f"{key}.stamp")
        except Exception:
            staged.unlink(missing_ok=True)
            raise
        return HTTPStatus.NO_CONTENT if existed else HTTPStatus.CREATED

    def move_emu_file(self, src_parts: list[str], dst_parts: list[str]) -> HTTPStatus:
        """Atomically promote `/emu-cache/.tmp/<file>` to `/emu-cache/<key>.bin`."""
        src_kind, _, src_name = parse_emu_target(src_parts)
        dst_kind, dst_key, dst_name = parse_emu_target(dst_parts)
        if src_kind != "tmp" or dst_kind != "bin":
            _raise_req(HTTPStatus.BAD_REQUEST, "MOVE requires .tmp source and .bin destination")
        src_path = self.emu_dir / ".tmp" / src_name
        dst_path = self.emu_dir / dst_name
        with self._lock:
            if not src_path.is_file():
                _raise_req(HTTPStatus.NOT_FOUND, "staging file not found")
            existed = dst_path.exists()
            src_path.replace(dst_path)
            touch_stamp(self.emu_dir / ".lru", f"{dst_key}.stamp")
        return HTTPStatus.NO_CONTENT if existed else HTTPStatus.CREATED

    def delete_emu_entry(self, parts: list[str]) -> HTTPStatus:
        """Delete an emulator cache entry (`.bin`, `.sha256`, `.lru` stamp)."""
        kind, key, filename = parse_emu_target(parts)
        if kind == "tmp":
            target = self.emu_dir / ".tmp" / filename
            if not target.is_file():
                _raise_req(HTTPStatus.NOT_FOUND, "not found")
            target.unlink()
            return HTTPStatus.NO_CONTENT
        if kind not in ("bin", "sha256"):
            _raise_req(HTTPStatus.BAD_REQUEST, "invalid delete target")
        removed = False
        with self._lock:
            for candidate in (
                self.emu_dir / f"{key}.bin",
                self.emu_dir / f"{key}.sha256",
                self.emu_dir / ".lru" / f"{key}.stamp",
            ):
                if candidate.exists():
                    candidate.unlink()
                    removed = True
        if not removed:
            _raise_req(HTTPStatus.NOT_FOUND, "not found")
        return HTTPStatus.NO_CONTENT


class LabArtifactHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler serving `/health` and `/emu-cache/`."""

    protocol_version = "HTTP/1.1"
    store: CacheStore

    def log_message(self, fmt: str, *args: object) -> None:
        """Emit concise request log line to stderr."""
        msg = fmt % args
        sys.stderr.write(f"[lab-artifact-server] {self.address_string()} {msg}\n")

    def _is_read_only(self) -> bool:
        return self.store.read_only

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
        *,
        send_body: bool = True,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if status >= HTTPStatus.BAD_REQUEST:
            self.close_connection = True
            self.send_header("Connection", "close")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if send_body and body:
            self.wfile.write(body)

    def _send_file(
        self,
        path: Path,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
        *,
        send_body: bool = True,
    ) -> None:
        size = path.stat().st_size
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(size))
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if send_body:
            with path.open("rb") as handle:
                shutil.copyfileobj(handle, self.wfile, STREAM_CHUNK_BYTES)

    def _handle_read(self, *, send_body: bool) -> None:
        raw_path = urllib.parse.urlsplit(self.path).path
        if raw_path == "/health":
            self._send_bytes(HTTPStatus.OK, b"ra8-lab-artifact-server ok\n", send_body=send_body)
            return
        emu_parts = _clean_rel_parts(self.path, "/emu-cache/")
        if emu_parts is not None:
            self._serve_emu_read(emu_parts, send_body=send_body)
            return
        _raise_req(HTTPStatus.NOT_FOUND, "not found")

    def _serve_emu_read(self, emu_parts: list[str], *, send_body: bool) -> None:
        if not emu_parts:
            self._send_bytes(
                HTTPStatus.OK,
                self.store.emu_index(),
                content_type="application/json",
                send_body=send_body,
            )
            return
        path, lru_updated = self.store.get_emu_file(emu_parts)
        headers = {"X-RA8-Cache-LRU-Updated": "1"} if lru_updated else None
        self._send_file(path, _content_type_for(path), extra_headers=headers, send_body=send_body)

    def _dispatch(self, fn: object) -> None:
        try:
            fn()  # type: ignore[operator]
        except RequestError as err:
            self._send_bytes(err.status, f"{err.message}\n".encode())
        except (OSError, ValueError) as exc:
            self._send_bytes(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                f"internal error: {exc}\n".encode("utf-8", errors="replace"),
            )

    def do_GET(self) -> None:
        """Serve GET requests."""
        self._dispatch(lambda: self._handle_read(send_body=True))

    def do_HEAD(self) -> None:
        """Serve HEAD requests."""
        self._dispatch(lambda: self._handle_read(send_body=False))

    def do_PUT(self) -> None:
        """Handle atomic PUT uploads."""
        self._dispatch(self._handle_put)

    def _handle_put(self) -> None:
        if self._is_read_only():
            _raise_req(HTTPStatus.METHOD_NOT_ALLOWED, "read-only endpoint")
        transfer_enc = self.headers.get("Transfer-Encoding", "").lower()
        raw_len = self.headers.get("Content-Length")
        length: int | None
        if "chunked" in transfer_enc:
            length = None
        elif raw_len is not None:
            try:
                length = int(raw_len)
            except ValueError as exc:
                msg = "invalid Content-Length"
                raise RequestError(HTTPStatus.BAD_REQUEST, msg) from exc
        else:
            _raise_req(HTTPStatus.LENGTH_REQUIRED, "Content-Length or chunked body required")
            raise AssertionError
        emu_parts = _clean_rel_parts(self.path, "/emu-cache/")
        if emu_parts is not None:
            status = self.store.put_emu_file(emu_parts, self.rfile, length)
            self._send_bytes(status, b"", send_body=False)
            return
        _raise_req(HTTPStatus.NOT_FOUND, "not found")

    def do_MOVE(self) -> None:
        """Handle atomic MOVE promotion from `/emu-cache/.tmp/`."""
        self._dispatch(self._handle_move)

    def _handle_move(self) -> None:
        if self._is_read_only():
            _raise_req(HTTPStatus.METHOD_NOT_ALLOWED, "read-only endpoint")
        dest_hdr = self.headers.get("Destination", "")
        if not dest_hdr:
            _raise_req(HTTPStatus.BAD_REQUEST, "Destination header required")
        dest_norm = posixpath.normpath(urllib.parse.urlsplit(dest_hdr).path)
        src_parts = _clean_rel_parts(self.path, "/emu-cache/")
        dst_parts = _clean_rel_parts(dest_norm, "/emu-cache/")
        if src_parts is None or dst_parts is None:
            _raise_req(HTTPStatus.BAD_REQUEST, "MOVE is only supported within /emu-cache/")
            raise AssertionError
        status = self.store.move_emu_file(src_parts, dst_parts)
        self._send_bytes(status, b"", send_body=False)

    def do_DELETE(self) -> None:
        """Handle DELETE requests when endpoint is writable."""
        self._dispatch(self._handle_delete)

    def _handle_delete(self) -> None:
        if self._is_read_only():
            _raise_req(HTTPStatus.METHOD_NOT_ALLOWED, "read-only endpoint")
        emu_parts = _clean_rel_parts(self.path, "/emu-cache/")
        if emu_parts is not None:
            status = self.store.delete_emu_entry(emu_parts)
            self._send_bytes(status, b"", send_body=False)
            return
        _raise_req(HTTPStatus.NOT_FOUND, "not found")

    def do_MKCOL(self) -> None:
        """Accept idempotent WebDAV MKCOL directory probes on writable paths."""
        if self._is_read_only():
            self._send_bytes(HTTPStatus.METHOD_NOT_ALLOWED, b"read-only endpoint\n")
            return
        self._send_bytes(HTTPStatus.CREATED, b"", send_body=False)


def _content_type_for(path: Path) -> str:
    if path.name.endswith(".json"):
        return "application/json"
    if path.name.endswith(".sha256"):
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


class ThreadingArtifactServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Multi-threaded HTTP server bound to loopback behind Nginx."""

    daemon_threads = True
    allow_reuse_address = True


def _req(
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = dict(headers or {})
    if (
        body is not None
        and "Content-Length" not in req_headers
        and "Transfer-Encoding" not in req_headers
    ):
        req_headers["Content-Length"] = str(len(body))
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=HTTP_TIMEOUT_SECONDS)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        return (resp.status, dict(resp.getheaders()), resp.read())
    finally:
        conn.close()


def _selftest_emu(port: int, emu_dir: Path) -> None:
    key_a = "1111111a-x86_64-0.17.0-aaaa1111"
    key_b = "2222222b-x86_64-0.17.0-bbbb2222"
    payload_a = b"A" * SELFTEST_PAYLOAD_BYTES
    payload_b = b"B" * SELFTEST_PAYLOAD_BYTES
    sha_a = hashlib.sha256(payload_a).hexdigest()
    sha_b = hashlib.sha256(payload_b).hexdigest()

    st, _, _ = _req(port, "GET", f"/emu-cache/{key_a}.bin")
    _check(st == HTTPStatus.NOT_FOUND, f"expected 404 miss, got {st}")
    st, _, _ = _req(port, "PUT", f"/emu-cache/{key_a}.bin", payload_a)
    _check(st in (HTTPStatus.CREATED, HTTPStatus.NO_CONTENT), f"PUT bin failed: {st}")
    bad_sidecar = f"{'0' * 64}  {key_a}.bin\n".encode()
    st, _, _ = _req(port, "PUT", f"/emu-cache/{key_a}.sha256", bad_sidecar)
    _check(st == HTTPStatus.UNPROCESSABLE_ENTITY, f"expected 422 on bad sidecar, got {st}")
    st, _, _ = _req(port, "PUT", f"/emu-cache/{key_a}.sha256", f"{sha_a}  {key_a}.bin\n".encode())
    _check(st in (HTTPStatus.CREATED, HTTPStatus.NO_CONTENT), f"PUT sha256 failed: {st}")

    st, _, _ = _req(port, "PUT", f"/emu-cache/.tmp/{key_b}.bin.tmp", payload_b)
    _check(st in (HTTPStatus.CREATED, HTTPStatus.NO_CONTENT), f"staged PUT failed: {st}")
    st, _, _ = _req(
        port,
        "MOVE",
        f"/emu-cache/.tmp/{key_b}.bin.tmp",
        headers={"Destination": f"/emu-cache/{key_b}.bin"},
    )
    _check(st in (HTTPStatus.CREATED, HTTPStatus.NO_CONTENT), f"MOVE failed: {st}")
    st, _, _ = _req(port, "PUT", f"/emu-cache/{key_b}.sha256", f"{sha_b}  {key_b}.bin\n".encode())
    _check(st in (HTTPStatus.CREATED, HTTPStatus.NO_CONTENT), f"PUT B sha256 failed: {st}")
    _check(not list((emu_dir / ".staging").iterdir()), "staging dir must be empty")

    time.sleep(SELFTEST_SLEEP_SECONDS)
    before_hit = (emu_dir / ".lru" / f"{key_a}.stamp").stat().st_mtime_ns
    st, hdrs, got = _req(port, "GET", f"/emu-cache/{key_a}.bin")
    _check(st == HTTPStatus.OK and got == payload_a, "GET bin payload mismatch")
    _check(hdrs.get("X-RA8-Cache-LRU-Updated") == "1", "expected LRU header")
    _check((emu_dir / ".lru" / f"{key_a}.stamp").stat().st_mtime_ns > before_hit, "stamp unchanged")


def _selftest_security(port: int, emu_dir: Path) -> None:
    st, _, _ = _req(port, "GET", "/emu-cache/../secret")
    _check(st == HTTPStatus.BAD_REQUEST, f"expected 400 on traversal, got {st}")
    st, _, _ = _req(port, "GET", "/hil-artifacts/12345/abcdef1/ek-ra8d2/blink.elf")
    _check(st == HTTPStatus.NOT_FOUND, f"expected 404 on removed hil-artifacts route, got {st}")

    # LF-only multi-chunk body must not consume the next chunk size byte.
    out_buf = io.BytesIO()
    _copy_chunked(io.BytesIO(b"2\nab\n3\ncde\n0\n\n"), out_buf, 64)
    _check(out_buf.getvalue() == b"abcde", "LF-terminated chunk framing corrupted payload")

    # Excessive trailer lines must fail with 400 instead of looping unboundedly.
    trailers = b"0\r\n" + (b"X-T: 1\r\n" * (MAX_CHUNK_TRAILERS + 2)) + b"\r\n"
    try:
        _copy_chunked(io.BytesIO(trailers), io.BytesIO(), 64)
    except RequestError as exc:
        _check(exc.status == HTTPStatus.BAD_REQUEST, "trailer cap must raise 400")
    else:
        msg = "expected RequestError on unbounded chunked trailers"
        raise AssertionError(msg)

    # Negative Content-Length must raise 400, not 413.
    try:
        stage_stream(emu_dir / ".staging", io.BytesIO(b""), -1, 64)
    except RequestError as exc:
        _check(exc.status == HTTPStatus.BAD_REQUEST, "negative length must raise 400")
    else:
        msg = "expected RequestError on negative content length"
        raise AssertionError(msg)

    # touch_stamp must refuse symlinks instead of following them.
    target = emu_dir / ".lru" / "real.target"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"keep")
    link = emu_dir / ".lru" / "symlink.stamp"
    link.symlink_to(target)
    try:
        touch_stamp(link.parent, link.name)
    except RequestError:
        pass
    else:
        msg = "touch_stamp must refuse symlinked stamp files"
        raise AssertionError(msg)
    link.unlink()
    target.unlink()
    _check(uuid.UUID(int=0).int == 0, "sanity check")


def selftest() -> int:
    """Verify atomic staging, sidecar checking, hit-time LRU, and security guards."""
    with tempfile.TemporaryDirectory(prefix="ra8-lab-artifact-selftest-") as tmp:
        emu_dir = Path(tmp) / "emu-cache"
        store = CacheStore(emu_dir)

        class _Handler(LabArtifactHandler):
            pass

        _Handler.store = store
        srv = ThreadingArtifactServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            port = srv.server_address[1]
            st, _, body = _req(port, "GET", "/health")
            _check(st == HTTPStatus.OK and b"ok" in body, "health check failed")
            _selftest_emu(port, emu_dir)
            _selftest_security(port, emu_dir)
        finally:
            srv.shutdown()
            srv.server_close()
    print("lab_artifact_server.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Serve the lab emulator cache backend or run offline selftest."""
    parser = argparse.ArgumentParser(description="RA8 lab emulator cache server")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--emu-cache-dir", type=Path, default=DEFAULT_EMU_DIR)
    parser.add_argument("--max-upload-bytes", type=int, default=DEFAULT_MAX_UPLOAD_BYTES)
    parser.add_argument("--read-only", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args(argv)
    if args.selftest:
        return selftest()
    store = CacheStore(
        args.emu_cache_dir,
        max_upload_bytes=args.max_upload_bytes,
        read_only=args.read_only,
    )

    class _Handler(LabArtifactHandler):
        pass

    _Handler.store = store
    srv = ThreadingArtifactServer((args.bind, args.port), _Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
