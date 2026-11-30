# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Plan-only development service runtime; no provisioning or credential fallback."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
from contextlib import suppress
from http import HTTPStatus
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

STATE_KEY = "ra8ci-service/development.tfstate"
PROXMOX_IDENTITY = "ra8ci-service@pve!development"
PROXMOX_KV_PATH = "infra/ra8ci-service/development/proxmox"
MAX_PORT = 65535
MIN_KEY_LENGTH = 32
MAX_CONFIG_BYTES = 65536
CONTROL_START = 32
DELETE_CHAR = 127
FIELDS = {
    "openbao_address",
    "role_id",
    "secret_id",
    "state_passphrase",
    "s3_endpoint",
    "s3_bucket",
    "s3_region",
    "s3_access_key",
    "s3_secret_key",
    "ca_file",
    "tofu_binary",
    "runtime_directory",
    "variables",
}
RESERVED = {
    "proxmox_api_token",
    "openbao_address",
    "openbao_role_id",
    "openbao_secret_id",
    "openbao_auth_path",
    "openbao_kv_mount",
    "openbao_secret_path",
    "state_encryption_passphrase",
    "start_after_review",
}


def require(condition: bool, message: str) -> None:
    """Reject without reflecting runtime input."""
    if not condition:
        raise ValueError(message)


def protected_path(raw: str, *, directory: bool = False, private: bool = True) -> Path:
    """Check Linux ownership, mode and every ancestor before reading input."""
    path = Path(raw)
    require(path.is_absolute() and ".." not in path.parts, "absolute safe path required")
    for item in (path, *path.parents):
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink rejected")
        require(info.st_uid in {0, os.getuid()}, "untrusted owner")
        require(not info.st_mode & 0o022, "writable path rejected")
    info = path.stat()
    require(
        stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), "wrong path type"
    )
    if private:
        require(info.st_uid == os.getuid(), "private input must be caller owned")
        require(
            stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600),
            "private input mode rejected",
        )
    return path


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    """Reject ambiguous JSON rather than accepting the last sensitive value."""
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def reject_ambient() -> None:
    """Refuse competing credential, TLS, tracing and CLI configuration sources."""
    prefixes = ("TF_", "TOFU_", "AWS_", "VAULT_", "BAO_", "PROXMOX_", "LD_", "DYLD_")
    names = {
        "RA8_TERRAFORM_CREDENTIALS",
        "RA8_OPENBAO_ENV",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    }
    require(
        not any(key.upper().startswith(prefixes) or key.upper() in names for key in os.environ),
        "ambient runtime override rejected",
    )


def invalid_constant(_value: str) -> None:
    """Non-finite numbers are not JSON runtime inputs."""
    require(condition=False, message="invalid JSON constant")


def https_origin(value: str) -> None:
    """Permit only a CA-verified HTTPS origin, without embedded credentials."""
    require(not any(char.isspace() or char in "?#\\" for char in value), "invalid HTTPS origin")
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and bool(parsed.hostname), "HTTPS origin required")
    require(
        parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment
        and parsed.path in {"", "/"},
        "invalid HTTPS origin",
    )
    require(parsed.port is None or 1 <= parsed.port <= MAX_PORT, "invalid origin port")


def validate_config(config: dict, root: Path) -> None:
    """Validate the complete dedicated contract before starting any child."""
    require(isinstance(config, dict) and config.keys() == FIELDS, "incorrect config fields")
    for key in FIELDS - {"variables"}:
        value = config[key]
        require(
            isinstance(value, str)
            and bool(value.strip())
            and value == value.strip()
            and not any(ord(char) < CONTROL_START or ord(char) == DELETE_CHAR for char in value),
            "invalid config value",
        )
    require(len(config["state_passphrase"]) >= MIN_KEY_LENGTH, "state passphrase too short")
    https_origin(config["openbao_address"])
    https_origin(config["s3_endpoint"])
    require(
        re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", config["s3_bucket"]) is not None,
        "invalid bucket",
    )
    require(re.fullmatch(r"[a-z0-9-]+", config["s3_region"]) is not None, "invalid region")
    variables = config["variables"]
    allowed = (
        set(
            re.findall(
                r'variable "([a-z0-9_]+)"', (root / "variables.tf").read_text(encoding="utf-8")
            )
        )
        - RESERVED
    )
    require(
        isinstance(variables, dict) and variables.keys() <= allowed, "reserved or unknown variable"
    )
    # Reject non-JSON values even when called directly rather than through main.
    json.dumps(variables, allow_nan=False)


def backend(config: dict) -> dict:
    """Select exactly one development object with locking and verified TLS."""
    return {
        "bucket": config["s3_bucket"],
        "region": config["s3_region"],
        "key": STATE_KEY,
        "endpoints": {"s3": config["s3_endpoint"]},
        "use_path_style": True,
        "use_lockfile": True,
        "skip_credentials_validation": True,
        "skip_region_validation": True,
        "skip_requesting_account_id": True,
        "skip_metadata_api_check": True,
    }


def child_environment(config: dict, scratch: Path) -> dict[str, str]:
    """Drop ambient CLI args, workspaces, credentials, tracing and provider overrides."""
    variables = dict(config["variables"])
    variables.update(
        state_encryption_passphrase=config["state_passphrase"],
        proxmox_api_token="",  # Filled only immediately before plan/import.
        start_after_review=False,
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(scratch),
        "TMPDIR": str(scratch),
        "LANG": "C.UTF-8",
        "TF_IN_AUTOMATION": "1",
        "TF_INPUT": "0",
        "TF_WORKSPACE": "default",
        "TF_CLI_CONFIG_FILE": str(scratch / "tofurc"),
        "AWS_ACCESS_KEY_ID": config["s3_access_key"],
        "AWS_SECRET_ACCESS_KEY": config["s3_secret_key"],
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_CA_BUNDLE": config["ca_file"],
        "SSL_CERT_FILE": config["ca_file"],
    }
    env.update(
        {
            f"TF_VAR_{key}": value if isinstance(value, str) else json.dumps(value)
            for key, value in variables.items()
        }
    )
    return env


class NoRedirect(HTTPRedirectHandler):
    """Never forward a credential to a redirect target."""

    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        """Refuse redirects rather than copying authentication headers."""
        return


def credential_json(config: dict, path: str, body: dict | None = None, token: str = "") -> dict:
    """Perform only bounded HTTPS AppRole login or exact KV data reads."""
    require(
        path in {"auth/approle/login", "kv/data/" + PROXMOX_KV_PATH}, "credential path rejected"
    )
    https_origin(config["openbao_address"])
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    opener = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=ssl.create_default_context(cafile=config["ca_file"])),
        NoRedirect(),
    )
    request = Request(  # noqa: S310 -- strict HTTPS origin and fixed credential paths
        config["openbao_address"].rstrip("/") + "/v1/" + path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers,
        method="GET" if body is None else "POST",
    )
    try:
        with opener.open(request, timeout=20) as response:
            require(response.status == HTTPStatus.OK, "credential request rejected")
            content = response.read(MAX_CONFIG_BYTES + 1)
    except HTTPError:
        message = "credential request rejected"
        raise ValueError(message) from None
    require(len(content) <= MAX_CONFIG_BYTES, "credential response exceeds limit")
    return json.loads(content, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def proxmox_token(config: dict) -> str:
    """Read one dedicated token without provider token introspection or disk writes."""
    login = credential_json(
        config,
        "auth/approle/login",
        {"role_id": config["role_id"], "secret_id": config["secret_id"]},
    )
    bao = login["auth"]["client_token"]
    require(isinstance(bao, str) and bao and not any(c.isspace() for c in bao), "login rejected")
    secret = credential_json(config, "kv/data/" + PROXMOX_KV_PATH, token=bao)
    value = secret["data"]["data"]["api_token"]
    require(
        isinstance(value, str)
        and value.partition("=")[0] == PROXMOX_IDENTITY
        and bool(value.partition("=")[2])
        and not any(c.isspace() for c in value),
        "provider identity mismatch",
    )
    return value


def run_child(binary: Path, args: list[str], root: Path, env: dict) -> None:
    """Discard provider diagnostics, and reap the complete child group on failure."""
    with subprocess.Popen(  # noqa: S603 -- checked binary and fixed command grammar
        [str(binary), *args],
        cwd=root,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            require(process.wait(timeout=300) == 0, "OpenTofu operation failed")
        finally:
            # Providers can outlive a failed parent; all belong to this new session.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()


def prepare_root(config: dict, root: Path, scratch: Path) -> None:
    """Copy only reviewed modules, excluding local overrides and backend caches."""
    for name in (
        "main.tf",
        "provider.tf",
        "variables.tf",
        "versions.tf",
        "outputs.tf",
        ".terraform.lock.hcl",
    ):
        shutil.copyfile(root / name, scratch / name)
    (scratch / "tofurc").write_text("", encoding="utf-8")
    versions = (scratch / "versions.tf").read_text(encoding="utf-8")
    require('required_version = "= 1.13.0"' in versions, "OpenTofu pin missing")
    (scratch / "backend.tfbackend.json").write_text(json.dumps(backend(config)), encoding="utf-8")


def verify_version(binary: Path, scratch: Path) -> None:
    """Check the tool version without giving the process any credentials."""
    result = subprocess.run(  # noqa: S603 -- operator-reviewed protected binary
        [str(binary), "version", "-json"],
        cwd=scratch,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(scratch),
            "TF_CLI_CONFIG_FILE": str(scratch / "tofurc"),
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=15,
        check=False,
    )
    require(result.returncode == 0, "version check failed")
    value = json.loads(result.stdout)
    require(
        isinstance(value, dict) and value.get("terraform_version") == "1.13.0",
        "OpenTofu 1.13.0 required",
    )


def execute(config: dict, root: Path, operation: str) -> None:
    """Initialize a fresh private root, validate, and optionally save an encrypted plan."""
    require(operation in {"validate", "plan"}, "only validate or plan is supported")
    validate_config(config, root)
    binary = protected_path(config["tofu_binary"], private=False)
    protected_path(config["ca_file"])
    runtime = protected_path(config["runtime_directory"], directory=True)
    require(not runtime.is_relative_to(root.parents[3]), "runtime must be outside checkout")
    destination = runtime / "review.tfplan"
    require(not destination.exists() and not destination.is_symlink(), "review plan already exists")
    with tempfile.TemporaryDirectory(prefix="service-", dir=runtime) as temporary:
        scratch = Path(temporary)
        prepare_root(config, root, scratch)
        verify_version(binary, scratch)
        env = child_environment(config, scratch)
        run_child(
            binary,
            [
                "init",
                "-input=false",
                "-no-color",
                "-lockfile=readonly",
                "-backend-config=backend.tfbackend.json",
            ],
            scratch,
            env,
        )
        run_child(binary, ["validate", "-no-color"], scratch, env)
        if operation == "plan":
            env["TF_VAR_proxmox_api_token"] = proxmox_token(config)
            run_child(
                binary,
                ["plan", "-input=false", "-no-color", "-lock-timeout=0s", "-out=review.tfplan"],
                scratch,
                env,
            )
            plan = protected_path(str(scratch / "review.tfplan"))
            # Hard-link publication is atomic and never replaces a prior reviewed plan.
            os.link(plan, destination)


def interrupted(_signum: int, _frame: object) -> None:
    """Unwind the child and private temporary directory on handled termination."""
    raise KeyboardInterrupt


def main() -> int:
    """Load only the explicit service input and emit no runtime values or diagnostics."""
    try:
        require(sys.platform == "linux", "service runtime requires Linux")
        require(sys.argv[1:] in [["plan"], ["validate"]], "only validate or plan is supported")
        reject_ambient()
        os.umask(0o077)
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGHUP, interrupted)
        path = protected_path(os.environ.get("RA8_SERVICE_RUNTIME_CONFIG", ""))
        require(
            not path.is_relative_to(Path(__file__).resolve().parents[2]),
            "runtime config must be outside checkout",
        )
        require(path.stat().st_size <= MAX_CONFIG_BYTES, "config exceeds size limit")
        config = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=invalid_constant,
        )
        execute(config, Path(__file__).parent / "environments" / "ra8ci-service", sys.argv[1])
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
    ):
        print("error: service runtime refused or failed; no apply was attempted.", file=sys.stderr)
        return 1
    print("Service runtime completed; saved-plan review and deployment gates remain.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
