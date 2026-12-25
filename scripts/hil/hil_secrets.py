# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Resolve the HIL Tapo secrets from OpenBao, falling back to a local .env.

Prefers the self-hosted OpenBao vault (talked to over HTTP by
openbao_client.py -- the existing k3s pod at BAO_ADDR, nothing spun up
locally) and falls back to the local .env so the smart plugs stay
controllable even when OpenBao or the k3s cluster is down.

Resolution order (first that yields ALL required keys wins):
  1. OpenBao -- AppRole login, then read a KV v2 secret. Attempted only when
                the consumer credentials file exists and the server answers
                within a short timeout.
  2. .env    -- python-dotenv into the process environment (the unchanged
                legacy behaviour); also the fallback for ANY OpenBao failure.

Note "ALL required keys": a partial OpenBao read is treated as a miss and
falls through, rather than leaving some keys vault-sourced and others stale
from the environment.

The OpenBao consumer credentials live OUTSIDE the repo in a 0600 file at
~/.config/hil/openbao.env (override the path with HIL_OPENBAO_ENV). It holds
how to reach the vault and the AppRole identity -- never the Tapo secrets
themselves. See openbao_client.py for the shared keys; hil-specific:
  BAO_SECRET_PATH   secret path under the mount (default "ra8d2/tapo")

populate_env() never raises on an OpenBao error: it always returns a source
string ("openbao", "dotenv", or "none") and leaves the .env-derived
environment intact for fallback.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secrets"))
from openbao_client import OpenBaoClient, OpenBaoError, load_config

# Map OpenBao KV keys -> the TAPO_* environment variables the consumer reads.
#
# TAPO_RELAY_* is intentionally NOT in this map: the relay plug's IP/MAC are
# non-secret and resolved from .env only. Adding it here would enlarge the
# all-keys-or-miss set checked in populate_env(), so an existing vault holding
# only the board/pi keys would read as an incomplete miss and break board/pi
# OpenBao resolution. Keep relay out of OpenBao resolution.
_KEY_TO_ENV = {
    "user": "TAPO_USER",
    "pass": "TAPO_PASS",
    "board_ip": "TAPO_BOARD_IP",
    "board_mac": "TAPO_BOARD_MAC",
    "pi_ip": "TAPO_PI_IP",
    "pi_mac": "TAPO_PI_MAC",
}


def _fetch_from_openbao() -> dict | None:
    """Read the Tapo secret from OpenBao, or None when it is not configured."""
    cfg = load_config()
    client = OpenBaoClient(cfg)
    if not client.configured:
        return None
    secret_path = cfg.get("BAO_SECRET_PATH", "ra8d2/tapo")
    data = client.kv_get(secret_path)
    if not isinstance(data, dict):
        return None
    out: dict[str, str] = {}
    for key, env in _KEY_TO_ENV.items():
        val = data.get(key)
        if isinstance(val, str) and val:
            out[env] = val
    return out


def _try_load_dotenv(path: Path) -> bool:
    """Load a regular non-symlink dotenv file, swallowing OSError cleanly."""
    if path.is_symlink() or not path.is_file():
        return False
    try:
        load_dotenv(path)
    except OSError:
        return False
    return True


def populate_env(env_file: Path, fallback_env: Path) -> str:
    """Populate os.environ with the TAPO_* secrets and return the source used.

    The .env baseline is loaded first so it is always present as a fallback,
    then OpenBao values are overlaid on top when -- and only when -- the vault
    yields a complete set. Any OpenBao or dotenv read error is swallowed.
    """
    source = "none"
    if _try_load_dotenv(env_file) or _try_load_dotenv(fallback_env):
        source = "dotenv"

    try:
        secrets = _fetch_from_openbao()
    except (OpenBaoError, OSError):
        secrets = None

    if secrets and all(env in secrets for env in _KEY_TO_ENV.values()):
        for env, value in secrets.items():
            os.environ[env] = value
        source = "openbao"
    return source



def _make_hil_selftest_handler(mode: dict[str, str]) -> type[BaseHTTPRequestHandler]:
    """Build a mock OpenBao HTTP handler driven by mutable mode state."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            del format, args

        def _send(self, code: int, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self._send(200, b'{"auth":{"client_token":"tok-hil"}}')

        def do_GET(self) -> None:
            if mode["kind"] == "complete":
                payload = {
                    "data": {
                        "data": {
                            "user": "vault-user",
                            "pass": "vault-pass",
                            "board_ip": "192.0.2.10",
                            "board_mac": "02:00:00:00:00:01",
                            "pi_ip": "192.0.2.11",
                            "pi_mac": "02:00:00:00:00:02",
                        }
                    }
                }
                self._send(200, json.dumps(payload).encode("utf-8"))
            elif mode["kind"] == "partial":
                self._send(200, b'{"data":{"data":{"user":"partial-only"}}}')
            else:
                self._send(200, b"<html>proxy-error</html>")

    return _Handler


def _check_hil_case(
    mode: dict[str, str],
    kind: str,
    files: tuple[Path, Path],
    want_source: str,
    want_user: str | None = None,
) -> None:
    """Clear TAPO_* vars, run populate_env under one mock mode, and verify."""
    for env_k in _KEY_TO_ENV.values():
        os.environ.pop(env_k, None)
    mode["kind"] = kind
    got = populate_env(files[0], files[1])
    if got != want_source or (want_user is not None and os.environ.get("TAPO_USER") != want_user):
        msg = f"hil_secrets selftest {kind}: got source={got!r}"
        raise RuntimeError(msg)


def _selftest() -> int:
    """Run deterministic local-HTTP and .env fallback selftests for hil_secrets."""
    mode = {"kind": "complete"}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_hil_selftest_handler(mode))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    saved_env = {k: os.environ.get(k) for k in ("HIL_OPENBAO_ENV", *_KEY_TO_ENV.values())}
    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bao_env = root / "openbao.env"
            bao_env.write_text(
                f"BAO_ADDR=http://127.0.0.1:{port}\nROLE_ID=r\nSECRET_ID=s\n",
                encoding="utf-8",
            )
            dotenv_file = root / ".env"
            dotenv_file.write_text(
                "TAPO_USER=dot-user\nTAPO_PASS=dot-pass\n"
                "TAPO_BOARD_IP=192.0.2.1\nTAPO_BOARD_MAC=02:00:00:00:00:10\n"
                "TAPO_PI_IP=192.0.2.2\nTAPO_PI_MAC=02:00:00:00:00:11\n",
                encoding="utf-8",
            )
            missing = root / "missing.env"
            os.environ["HIL_OPENBAO_ENV"] = str(bao_env)

            _check_hil_case(mode, "complete", (dotenv_file, missing), "openbao", "vault-user")
            _check_hil_case(mode, "partial", (dotenv_file, missing), "dotenv", "dot-user")
            _check_hil_case(mode, "html", (dotenv_file, missing), "dotenv")

            os.environ["HIL_OPENBAO_ENV"] = str(missing)
            _check_hil_case(mode, "complete", (missing, missing), "none")

            sym_env = root / "symlink.env"
            sym_env.symlink_to(dotenv_file)
            _check_hil_case(mode, "complete", (sym_env, missing), "none")
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)
    print("hil_secrets selftest: PASS")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        raise SystemExit(_selftest())
    raise SystemExit(1)
