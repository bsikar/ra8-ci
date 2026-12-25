# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Shared HTTP client for the EXISTING OpenBao server.

This does NOT run, embed, or spin up a vault. It is a thin urllib client
(no `bao` CLI needed) that talks to the OpenBao server you already run --
the server configured in BAO_ADDR. It performs
AppRole login plus KV v2 read / write / metadata, so the same operator
identity backs both the HIL Tapo secrets (hil_secrets.py) and the
root-of-trust key store (rot_keystore.py). No server = fall back to the
local path (see rot_keystore.py's `local` backend / the .env pattern).

Consumer config comes from an operator-controlled 0600 creds file (default
~/.config/hil/openbao.env, override with HIL_OPENBAO_ENV) or the matching
environment variables (e.g. CI injecting GitHub Actions secrets):

  BAO_ADDR          base URL, e.g. https://vault.example.invalid
  ROLE_ID           AppRole role id
  SECRET_ID         AppRole secret id
  BAO_APPROLE_PATH  auth mount        (default "approle")
  BAO_KV_MOUNT      KV v2 mount        (default "secret")

The file never holds the secrets themselves -- only how to reach the vault
and the AppRole identity.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_DEFAULT_CREDS = Path.home() / ".config" / "hil" / "openbao.env"
_HTTP_TIMEOUT_S = 6.0
_MAX_RESPONSE_BYTES = 256 * 1024
_GET_ARG_COUNT = 4


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Vault tokens and AppRole secrets never leak."""

    def redirect_request(  # noqa: PLR0913
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        del fp, msg, headers, newurl
        err_msg = f"OpenBao HTTP {code} redirect refused for {req.full_url}"
        raise OpenBaoError(err_msg)


_HTTP_OPENER = urllib.request.build_opener(_NoRedirectHandler)


class OpenBaoError(RuntimeError):
    """Any OpenBao transport, auth, or KV error (never leaks secret values)."""


def creds_path() -> Path:
    """Return the consumer creds file path, honouring HIL_OPENBAO_ENV."""
    override = os.environ.get("HIL_OPENBAO_ENV", "").strip()
    return Path(override) if override else _DEFAULT_CREDS


def _parse_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    # External, non-repo file: decode permissively rather than ASCII-strict.
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        out[key.strip()] = val.strip()
    return out


def load_config() -> dict[str, str]:
    """Load consumer config from the 0600 creds file, else the environment."""
    path = creds_path()
    if path.exists():
        return _parse_env_file(path)
    keys = ("BAO_ADDR", "ROLE_ID", "SECRET_ID", "BAO_APPROLE_PATH", "BAO_KV_MOUNT")
    return {k: os.environ[k] for k in keys if k in os.environ}


def _http_json(
    url: str,
    headers: dict[str, str],
    payload: dict | None = None,
    method: str | None = None,
) -> dict:
    if not url.startswith(("http://", "https://")):
        msg = "refusing non-http(s) OpenBao URL"
        raise OpenBaoError(msg)
    body = json.dumps(payload).encode("ascii") if payload is not None else None
    verb = method or ("POST" if payload is not None else "GET")
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    hdrs.update(headers)
    # Scheme guarded above; BAO_ADDR comes from a local 0600 operator-controlled
    # creds file, never untrusted input.
    req = urllib.request.Request(  # noqa: S310 -- HTTPS scheme validated above
        url, data=body, headers=hdrs, method=verb
    )
    try:
        with _HTTP_OPENER.open(req, timeout=_HTTP_TIMEOUT_S) as resp:
            raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
    except OpenBaoError:
        raise
    except urllib.error.HTTPError as exc:
        msg = f"OpenBao HTTP {exc.code} for {verb} {url}"
        raise OpenBaoError(msg) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        msg = f"OpenBao unreachable: {exc}"
        raise OpenBaoError(msg) from exc
    if len(raw_bytes) > _MAX_RESPONSE_BYTES:
        msg = f"OpenBao response exceeded {_MAX_RESPONSE_BYTES} bytes for {verb} {url}"
        raise OpenBaoError(msg)
    if not raw_bytes:
        return {}
    try:
        decoded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"OpenBao returned invalid JSON for {verb} {url}"
        raise OpenBaoError(msg) from exc
    if not isinstance(decoded, dict):
        msg = f"OpenBao returned non-object JSON for {verb} {url}"
        raise OpenBaoError(msg)
    return decoded


class OpenBaoClient:
    """AppRole-authenticated KV v2 client for a single OpenBao server."""

    def __init__(self, cfg: dict[str, str] | None = None) -> None:
        """Read connection settings from ``cfg``, or from the environment when None.

        Performs NO I/O and never raises on a missing setting -- every field
        defaults to empty. Reachability is a separate question answered by
        ``configured`` and ``login``, which is what lets a caller construct a
        client and then decide to fall back to a local store instead.
        """
        cfg = cfg if cfg is not None else load_config()
        self.addr = cfg.get("BAO_ADDR", "").rstrip("/")
        self.role_id = cfg.get("ROLE_ID", "")
        self.secret_id = cfg.get("SECRET_ID", "")
        self.approle = cfg.get("BAO_APPROLE_PATH", "approle")
        self.mount = cfg.get("BAO_KV_MOUNT", "secret")
        self._token: str | None = None

    @property
    def configured(self) -> bool:
        """True when address + AppRole identity are all present."""
        return bool(self.addr and self.role_id and self.secret_id)

    def login(self) -> str:
        """AppRole login; caches and returns the client token."""
        if self._token:
            return self._token
        if not self.configured:
            msg = "OpenBao not configured (missing BAO_ADDR / ROLE_ID / SECRET_ID)"
            raise OpenBaoError(msg)
        resp = _http_json(
            f"{self.addr}/v1/auth/{self.approle}/login",
            {},
            {"role_id": self.role_id, "secret_id": self.secret_id},
        )
        auth = resp.get("auth")
        token = auth.get("client_token") if isinstance(auth, dict) else None
        if not isinstance(token, str) or not token:
            msg = "OpenBao login returned no client_token"
            raise OpenBaoError(msg)
        self._token = token
        return token

    def _mount(self, mount: str | None) -> str:
        return mount or self.mount

    def kv_get(self, path: str, version: int | None = None, mount: str | None = None) -> dict:
        """Return one KV v2 version's secret data (latest unless version given)."""
        url = f"{self.addr}/v1/{self._mount(mount)}/data/{path}"
        if version is not None:
            url = f"{url}?version={int(version)}"
        resp = _http_json(url, {"X-Vault-Token": self.login()})
        outer = resp.get("data")
        inner = outer.get("data") if isinstance(outer, dict) else None
        if inner is None:
            return {}
        if not isinstance(inner, dict):
            msg = "OpenBao KV get returned non-object data"
            raise OpenBaoError(msg)
        return inner

    def kv_put(self, path: str, data: dict, mount: str | None = None) -> int:
        """Write a new KV v2 version; return the created version number."""
        resp = _http_json(
            f"{self.addr}/v1/{self._mount(mount)}/data/{path}",
            {"X-Vault-Token": self.login()},
            {"data": data},
        )
        outer = resp.get("data")
        raw_ver = outer.get("version", 0) if isinstance(outer, dict) else 0
        try:
            return int(raw_ver)
        except (TypeError, ValueError) as exc:
            msg = "OpenBao KV put returned non-integer version"
            raise OpenBaoError(msg) from exc

    def kv_metadata(self, path: str, mount: str | None = None) -> dict:
        """Return KV v2 metadata (per-version created_time, custom_metadata)."""
        url = f"{self.addr}/v1/{self._mount(mount)}/metadata/{path}"
        try:
            resp = _http_json(url, {"X-Vault-Token": self.login()})
        except OpenBaoError as exc:
            if "HTTP 404" in str(exc):
                return {}
            raise
        outer = resp.get("data")
        return outer if isinstance(outer, dict) else {}

    def kv_put_metadata(
        self,
        path: str,
        custom_metadata: dict[str, str],
        mount: str | None = None,
    ) -> None:
        """Set path-level custom_metadata (tags) on a KV v2 secret."""
        _http_json(
            f"{self.addr}/v1/{self._mount(mount)}/metadata/{path}",
            {"X-Vault-Token": self.login()},
            {"custom_metadata": custom_metadata},
        )

    def lookup_secret_id(
        self,
        role_name: str,
        *,
        secret_id_accessor: str | None = None,
        warn_threshold_s: int = 7 * 86400,
    ) -> dict:
        """Look up AppRole secret_id metadata and classify remaining TTL.

        Never returns or logs the secret_id value. HTTP 404 is reported as
        ``state="expired"`` with ``http_status=404``.
        """
        if not role_name or "/" in role_name or role_name in {".", ".."}:
            msg = "invalid OpenBao AppRole name"
            raise OpenBaoError(msg)
        if secret_id_accessor is not None:
            url = f"{self.addr}/v1/auth/{self.approle}/role/{role_name}/secret-id-accessor/lookup"
            payload = {"secret_id_accessor": secret_id_accessor}
        else:
            url = f"{self.addr}/v1/auth/{self.approle}/role/{role_name}/secret-id/lookup"
            payload = {"secret_id": self.secret_id}
        try:
            resp = _http_json(url, {"X-Vault-Token": self.login()}, payload)
        except OpenBaoError as exc:
            if "HTTP 404" in str(exc):
                return {
                    "role_name": role_name,
                    "state": "expired",
                    "remaining_seconds": 0,
                    "warn_threshold_seconds": warn_threshold_s,
                    "http_status": 404,
                }
            raise
        data = resp.get("data") or {}
        exp_raw = str(data.get("expiration_time") or "").strip()
        if not exp_raw:
            return {
                "role_name": role_name,
                "state": "fresh",
                "non_expiring": True,
                "warn_threshold_seconds": warn_threshold_s,
                "secret_id_accessor": data.get("secret_id_accessor", ""),
            }
        try:
            expires = datetime.fromisoformat(exp_raw)
        except ValueError as exc:
            msg = "OpenBao returned invalid expiration_time"
            raise OpenBaoError(msg) from exc
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        remaining_s = int((expires - datetime.now(UTC)).total_seconds())
        if remaining_s <= 0:
            state = "expired"
        elif remaining_s < warn_threshold_s:
            state = "expiring"
        else:
            state = "fresh"
        return {
            "role_name": role_name,
            "state": state,
            "expires_at": expires.isoformat(),
            "remaining_seconds": remaining_s,
            "warn_threshold_seconds": warn_threshold_s,
            "secret_id_accessor": data.get("secret_id_accessor", ""),
        }



_EXPECTED_KV_VERSION = 3


def _expect_openbao_error(fn: object, label: str) -> None:
    """Invoke zero-arg callable and require OpenBaoError."""
    try:
        fn()  # type: ignore[operator]
    except OpenBaoError:
        return
    msg = f"selftest expected OpenBaoError for {label}"
    raise RuntimeError(msg)


def _make_selftest_handler() -> type[BaseHTTPRequestHandler]:
    """Build a mock OpenBao server handler covering valid and hostile replies."""
    post_routes: dict[str, tuple[int, bytes]] = {
        "/v1/auth/approle/login": (200, b'{"auth":{"client_token":"tok-1"}}'),
        "/v1/auth/null/login": (200, b'{"auth":null}'),
        "/v1/secret/data/app": (200, b'{"data":{"version":3}}'),
        "/v1/auth/approle/role/expired/secret-id/lookup": (404, b"{}"),
        "/v1/auth/approle/role/badts/secret-id/lookup": (
            200,
            b'{"data":{"expiration_time":"not-a-date"}}',
        ),
        "/v1/auth/approle/role/fresh/secret-id/lookup": (
            200,
            b'{"data":{"expiration_time":"2099-01-01T00:00:00+00:00"}}',
        ),
    }
    get_routes: dict[str, tuple[int, bytes, dict[str, str]]] = {
        "/v1/secret/data/app": (200, b'{"data":{"data":{"k":"v"}}}', {}),
        "/v1/secret/data/redir": (302, b"{}", {"Location": "http://127.0.0.1/elsewhere"}),
        "/v1/secret/data/badjson": (200, b"<html>not-json</html>", {}),
        "/v1/secret/data/listjson": (200, b"[1,2,3]", {}),
        "/v1/secret/data/oversized": (200, b" " * (_MAX_RESPONSE_BYTES + 32), {}),
        "/v1/secret/metadata/missing": (404, b"{}", {}),
    }

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            del format, args

        def _send(self, code: int, body: bytes, extra: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            code, body = post_routes.get(self.path, (404, b"{}"))
            self._send(code, body)

        def do_GET(self) -> None:
            code, body, extra = get_routes.get(self.path, (404, b"{}", {}))
            self._send(code, body, extra)

    return _Handler


def _verify_client_selftest(base: str) -> None:
    """Exercise valid and error paths of OpenBaoClient against local mock server."""
    cli = OpenBaoClient({"BAO_ADDR": base, "ROLE_ID": "r", "SECRET_ID": "s"})
    checks = [
        (cli.kv_get("app") == {"k": "v"}, "kv_get valid failed"),
        (cli.kv_put("app", {"k": "v2"}) == _EXPECTED_KV_VERSION, "kv_put valid failed"),
        (cli.kv_metadata("missing") == {}, "kv_metadata 404 failed"),
        (cli.lookup_secret_id("expired")["state"] == "expired", "lookup_secret_id 404 failed"),
        (cli.lookup_secret_id("fresh")["state"] == "fresh", "lookup_secret_id fresh failed"),
    ]
    for ok, err_msg in checks:
        if not ok:
            raise RuntimeError(err_msg)

    _expect_openbao_error(lambda: cli.kv_get("redir"), "redirect")
    _expect_openbao_error(lambda: cli.kv_get("badjson"), "bad json")
    _expect_openbao_error(lambda: cli.kv_get("listjson"), "non-dict json")
    _expect_openbao_error(lambda: cli.kv_get("oversized"), "oversized body")
    _expect_openbao_error(lambda: cli.lookup_secret_id("badts"), "bad timestamp")
    _expect_openbao_error(lambda: cli.lookup_secret_id("../bad"), "invalid role")
    _expect_openbao_error(lambda: _http_json("file:///etc/passwd", {}), "bad scheme")
    null_cli = OpenBaoClient(
        {"BAO_ADDR": base, "ROLE_ID": "r", "SECRET_ID": "s", "BAO_APPROLE_PATH": "null"}
    )
    _expect_openbao_error(null_cli.login, "null auth")


def _selftest() -> int:
    """Run deterministic local-HTTP and tempfile selftests for openbao_client."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_selftest_handler())
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        _verify_client_selftest(f"http://127.0.0.1:{port}")
        with tempfile.TemporaryDirectory() as td:
            env_f = Path(td) / "openbao.env"
            env_f.write_text(
                "# comment\nBAO_ADDR=https://vault.example\nROLE_ID=r1\n",
                encoding="utf-8",
            )
            parsed = _parse_env_file(env_f)
            if parsed != {"BAO_ADDR": "https://vault.example", "ROLE_ID": "r1"}:
                msg = "env parse mismatch"
                raise RuntimeError(msg)
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
    print("openbao_client selftest: PASS")
    return 0


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--selftest"]:
        sys.exit(_selftest())
    if len(sys.argv) >= _GET_ARG_COUNT and sys.argv[1] == "get":
        req_path = sys.argv[2].removeprefix("secret/")
        req_key = sys.argv[3]
        try:
            client = OpenBaoClient()
            if not client.configured:
                sys.exit(1)
            secret_data = client.kv_get(req_path)
            if req_key in secret_data:
                print(secret_data[req_key])
                sys.exit(0)
        except (OpenBaoError, OSError):
            sys.exit(1)
    sys.exit(1)
