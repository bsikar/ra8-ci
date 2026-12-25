# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Bounded S3 and opt-in encrypted OpenTofu backend probes."""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from urllib.parse import quote, urlsplit

from ra8ci_plane_state import Credentials, ProbeAssertionError, verify_file_sha256

PINNED_TOFU_VERSION = "1.13.0"
# Observed installed binary digest; release archive provenance is recorded in STATE_STORE.md.
PINNED_TOFU_SHA256_LINUX_AMD64 = "1d57b45894d3b646811dccd9837eb8f4cd22b37186c5a241aad0263660582770"
COMMAND_TIMEOUT = 120
HOLDER_TIMEOUT = 60
READY_TIMEOUT = 10
MIN_CIPHERTEXT_BYTES = 28  # AES-GCM nonce plus authentication tag, before plaintext.
LOCK_DIAGNOSTIC = "Error: Error acquiring the state lock"
CurlRunner = Callable[..., tuple[int, str]]
TofuRunner = Callable[..., subprocess.CompletedProcess[str]]


def _require(condition: bool, message: str) -> None:
    """Raise only a fixed diagnostic, never untrusted command output."""
    if not condition:
        raise ProbeAssertionError(message)


def _validate_target(endpoint: str, bucket: str, region: str) -> str:
    """Allow verified HTTPS or loopback HTTP with no URL credentials or injection."""
    _require(isinstance(endpoint, str), "endpoint must be a URL")
    try:
        parsed = urlsplit(endpoint)
        port = parsed.port
    except ValueError:
        message = "invalid endpoint URL"
        raise ProbeAssertionError(message) from None
    _require(port is None or port > 0, "invalid endpoint port")
    host = parsed.hostname or ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    _require(
        parsed.scheme == "https" or (parsed.scheme == "http" and loopback),
        "endpoint requires HTTPS except on loopback",
    )
    _require(
        bool(host)
        and not parsed.username
        and not parsed.password
        and not parsed.query
        and not parsed.fragment
        and parsed.path in ("", "/")
        and re.fullmatch(r"[A-Za-z0-9.:/\[\]-]+", endpoint) is not None,
        "invalid endpoint URL",
    )
    _require(
        re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) is not None
        and ".." not in bucket,
        "invalid bucket name",
    )
    _require(re.fullmatch(r"[a-z0-9-]+", region) is not None, "invalid S3 region")
    return endpoint.rstrip("/")


def _validate_credentials(creds: Credentials) -> None:
    """Reject curl config metacharacters before constructing a credential file."""
    for value in (
        creds.access_key,
        creds.secret_key,
        creds.admin_access_key,
        creds.admin_secret_key,
    ):
        _require(
            isinstance(value, str)
            and bool(value)
            and re.fullmatch(r"[A-Za-z0-9_+/=.-]+", value) is not None,
            "invalid credential encoding",
        )


def _run_curl_sigv4(
    args: list[str],
    *,
    access_key: str,
    secret_key: str,
    ca_cert: Path | None = None,
    runner: CurlRunner | None = None,
) -> tuple[int, str]:
    """Keep credentials out of argv and bound both curl and subprocess execution."""
    for value in (access_key, secret_key):
        _require(
            re.fullmatch(r"[A-Za-z0-9_+/=.-]+", value) is not None, "invalid credential encoding"
        )
    if runner is not None:
        return runner(args, access_key, secret_key, ca_cert)
    with tempfile.TemporaryDirectory() as tmpdir:
        cfg = Path(tmpdir) / "curl.cfg"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        for flag_name in ("O_CLOEXEC", "O_NOFOLLOW"):
            open_flags |= getattr(os, flag_name, 0)
        fd = os.open(cfg, open_flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f'user = "{access_key}:{secret_key}"\n')
        cmd = [
            "curl",
            "-q",  # Must be first: ignore ~/.curlrc insecure/trace/output overrides.
            "-sS",
            "--connect-timeout",
            "10",
            "--max-time",
            "45",
            "-H",
            "x-amz-content-sha256: UNSIGNED-PAYLOAD",
            "--aws-sigv4",
            "aws:amz:us-east-1:s3",
            "--config",
            str(cfg),
        ]
        if ca_cert:
            cmd.extend(["--cacert", str(ca_cert)])
        try:
            proc = subprocess.run(  # noqa: S603 -- fixed curl argv, validated credentials
                [*cmd, *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=COMMAND_TIMEOUT,
            )
        except (OSError, subprocess.TimeoutExpired):
            message = "S3 probe command failed or timed out"
            raise ProbeAssertionError(message) from None
        return proc.returncode, proc.stdout


def _s3_request(
    args: list[str],
    creds: Credentials,
    ca_cert: Path | None,
    runner: CurlRunner | None = None,
    *,
    admin: bool = False,
) -> tuple[str, str]:
    """Require transport success and split an explicit HTTP status from the body."""
    rc, output = _run_curl_sigv4(
        ["--aws-sigv4", f"aws:amz:{creds.region}:s3", "-w", "\n%{http_code}", *args],
        access_key=creds.admin_access_key if admin else creds.access_key,
        secret_key=creds.admin_secret_key if admin else creds.secret_key,
        ca_cert=ca_cert,
        runner=runner,
    )
    _require(rc == 0, "S3 request transport failed")
    body, separator, status = output.rpartition("\n")
    _require(
        bool(separator) and re.fullmatch(r"[0-9]{3}", status) is not None,
        "S3 request returned no HTTP status",
    )
    return status, body


def _version_entries(body: str, key_id: str) -> list[str]:
    """Parse only exact-key S3 versions and refuse partial or malformed listings."""
    try:
        root = ET.fromstring(body)  # noqa: S314 -- bounded trusted TLS S3 API response
    except ET.ParseError:
        message = "invalid S3 version listing"
        raise ProbeAssertionError(message) from None
    _require(root.tag.rsplit("}", 1)[-1] == "ListVersionsResult", "invalid S3 version listing")
    truncated = root.findtext("{*}IsTruncated")
    _require(truncated == "false", "S3 versions truncated; cleanup remains pending")
    versions = []
    for entry in root:
        if entry.tag.rsplit("}", 1)[-1] not in ("Version", "DeleteMarker"):
            continue
        if entry.findtext("{*}Key") != key_id:
            continue
        version = entry.findtext("{*}VersionId")
        _require(bool(version), "S3 version has no version ID")
        versions.append(str(version))
    return versions


def _cleanup_versions(
    endpoint: str,
    creds: Credentials,
    key_id: str,
    ca_cert: Path | None,
    runner: CurlRunner | None = None,
) -> None:
    """Delete only the unique exact probe key's versions; never touch lock objects."""
    _require(
        re.fullmatch(
            r"(?:selftest/[a-f0-9]{32}/terraform.tfstate|"
            r"probe-condwrite-[a-f0-9]{32})",
            key_id,
        )
        is not None,
        "refusing cleanup outside a unique probe key",
    )
    base = f"{endpoint}/{creds.bucket}"
    status, body = _s3_request(
        [f"{base}?prefix={quote(key_id, safe='')}&versions="],
        creds,
        ca_cert,
        runner,
    )
    _require(status == "200", "cannot list probe versions; cleanup remains pending")
    for version in _version_entries(body, key_id):
        status, _ = _s3_request(
            ["-X", "DELETE", f"{base}/{key_id}?versionId={quote(version, safe='')}"],
            creds,
            ca_cert,
            runner,
        )
        _require(status == "204", "probe version deletion failed; cleanup remains pending")
    status, body = _s3_request(
        [f"{base}?prefix={quote(key_id, safe='')}&versions="],
        creds,
        ca_cert,
        runner,
    )
    _require(
        status == "200" and not _version_entries(body, key_id),
        "probe versions remain after cleanup",
    )


def _probe_bucket_versioning(
    endpoint: str,
    bucket: str,
    creds: Credentials,
    ca_cert: Path | None,
    runner: CurlRunner | None,
) -> list[str]:
    """Use an explicitly signed empty versioning query and verify the HTTP result."""
    versioning = (
        '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<Status>Enabled</Status></VersioningConfiguration>"
    )
    url = f"{endpoint}/{bucket}?versioning="
    status, _ = _s3_request(
        ["-X", "PUT", "--data-binary", versioning, url], creds, ca_cert, runner, admin=True
    )
    _require(status == "200", "enabling bucket versioning failed")
    status, body = _s3_request([url], creds, ca_cert, runner, admin=True)
    try:
        root = ET.fromstring(body)  # noqa: S314 -- trusted TLS S3 response
    except ET.ParseError:
        message = "invalid bucket versioning response"
        raise ProbeAssertionError(message) from None
    _require(
        status == "200" and root.findtext("{*}Status") == "Enabled",
        "bucket versioning readback failed",
    )
    return ["bucket versioning: enabled and read back"]


def _probe_bucket_access(
    endpoint: str,
    bucket: str,
    creds: Credentials,
    ca_cert: Path | None,
    runner: CurlRunner | None,
) -> list[str]:
    """Use read-only listing requests for allowed and unrelated bucket tests."""
    status, _ = _s3_request([f"{endpoint}/{bucket}?list-type=2"], creds, ca_cert, runner)
    _require(status == "200", "intended bucket access failed")
    denied_bucket = f"probe-denied-{uuid.uuid4().hex}"
    status, _ = _s3_request([f"{endpoint}/{denied_bucket}?list-type=2"], creds, ca_cert, runner)
    _require(status == "403", "unrelated bucket access was not denied")
    return ["bucket isolation: intended 200, unrelated 403"]


def _probe_conditional_put(
    endpoint: str,
    bucket: str,
    creds: Credentials,
    ca_cert: Path | None,
    runner: CurlRunner | None,
) -> list[str]:
    """Prove exactly 200 then 412 and remove only this probe's object versions."""
    key_id = f"probe-condwrite-{uuid.uuid4().hex}"
    print(f"probe-owned conditional key (retain for interrupted-run cleanup): {key_id}", flush=True)
    url = f"{endpoint}/{bucket}/{key_id}"
    try:
        for body, expected in (("one", "200"), ("two", "412")):
            status, _ = _s3_request(
                ["-X", "PUT", "-H", "If-None-Match: *", "--data-binary", body, url],
                creds,
                ca_cert,
                runner,
            )
            _require(status == expected, "conditional PUT assertion failed")
    finally:
        try:
            _cleanup_versions(endpoint, creds, key_id, ca_cert, runner)
        except (ProbeAssertionError, OSError):
            message = f"conditional cleanup failed; retain probe key for recovery: {key_id}"
            raise ProbeAssertionError(message) from None
    return ["conditional PUT: 200 then 412; exact-key versions cleaned"]


def run_s3_probe(
    creds: Credentials,
    *,
    endpoint: str | None = None,
    ca_cert: Path | None = None,
    runner: CurlRunner | None = None,
) -> list[str]:
    """Mutate only versioning and unique disposable keys, with bounded requests."""
    _validate_credentials(creds)
    target = _validate_target(endpoint or creds.endpoint, creds.bucket, creds.region)
    results = _probe_bucket_versioning(target, creds.bucket, creds, ca_cert, runner)
    results.extend(_probe_bucket_access(target, creds.bucket, creds, ca_cert, runner))
    results.extend(_probe_conditional_put(target, creds.bucket, creds, ca_cert, runner))
    return results


def _setup_tofu_workspace(
    root: Path,
    bucket: str,
    key_id: str,
    region: str,
    endpoint: str,
) -> None:
    """Render only terraform_data, with enforced state encryption and holder marker."""
    _validate_target(endpoint, bucket, region)
    _require(
        re.fullmatch(r"selftest/[a-f0-9]{32}/terraform.tfstate", key_id) is not None,
        "invalid probe state key",
    )
    backend = {"bucket": bucket, "key": key_id, "region": region}
    fields = "\n".join(f"    {name} = {json.dumps(value)}" for name, value in backend.items())
    main_tf = """terraform {
  backend "s3" {
FIELDS
    endpoints = { s3 = ENDPOINT }
    use_path_style = true
    use_lockfile = true
    skip_credentials_validation = true
    skip_region_validation = true
    skip_requesting_account_id = true
    skip_metadata_api_check = true
  }
  encryption {
    key_provider "pbkdf2" "k" { passphrase = var.passphrase }
    method "aes_gcm" "m" { keys = key_provider.pbkdf2.k }
    state {
      method = method.aes_gcm.m
      enforced = true
    }
  }
}
variable "passphrase" { sensitive = true }
variable "hold" { default = false }
resource "terraform_data" "probe" {
  input = "ra8ci-plane-state-selftest"
  provisioner "local-exec" {
    command = var.hold ? "printf ready > holder.ready; sleep 15" : "true"
  }
}
""".replace("FIELDS", fields).replace("ENDPOINT", json.dumps(endpoint))
    (root / "main.tf").write_text(main_tf, encoding="utf-8")


def _tofu_command(
    root: Path,
    tofu_bin: Path,
    env: dict[str, str],
    runner: TofuRunner,
    args: list[str],
) -> subprocess.CompletedProcess[str]:
    """Bound every synchronous operation and redact all tool output on errors."""
    try:
        return runner(
            [str(tofu_bin), *args],
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=COMMAND_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired):
        message = "OpenTofu command failed or timed out"
        raise ProbeAssertionError(message) from None


def _wait_holder_ready(holder: subprocess.Popen[str], marker: Path) -> None:
    """Observe the holder's provisioner marker while the holder is still running."""
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        _require(holder.poll() is None, "holder exited before readiness")
        if marker.is_file() and marker.read_text(encoding="utf-8") == "ready":
            return
        time.sleep(0.05)
    message = "holder readiness timed out"
    raise ProbeAssertionError(message)


def _stop_holder(holder: subprocess.Popen[str]) -> None:
    """Terminate/reap only our child and its private POSIX process group."""
    if os.name == "posix":
        # A successful child may already have reaped its private group.
        with suppress(ProcessLookupError):
            os.killpg(holder.pid, signal.SIGTERM)
    elif holder.poll() is None:
        holder.terminate()
    try:
        holder.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            with suppress(ProcessLookupError):
                os.killpg(holder.pid, signal.SIGKILL)
        else:
            holder.kill()
        holder.communicate(timeout=5)


def _assert_contender(result: subprocess.CompletedProcess[str]) -> None:
    """A failing command alone is insufficient proof of concurrent lock refusal."""
    _require(result.returncode != 0, "contender succeeded while holder held the lock")
    # -no-color makes this stable; require the complete diagnostic line, not 'lock'.
    output = result.stdout + "\n" + result.stderr
    diagnostic_lines = output.splitlines()
    _require(
        LOCK_DIAGNOSTIC in (line.strip() for line in diagnostic_lines),
        "contender failed without the expected lock-acquisition diagnostic",
    )
    _require(
        re.search(r"StatusCode:\s*412\b", output) is not None
        and "PreconditionFailed" in output
        and "PutObject" in output,
        "contender lock failure was not S3 conditional contention",
    )


def _run_tofu_concurrency_probe(
    root: Path,
    tofu_bin: Path,
    env: dict[str, str],
    runner: TofuRunner,
    *,
    popen_factory: Callable[..., subprocess.Popen[str]] = subprocess.Popen,
) -> None:
    """Hold a real asynchronous replacement while a separate plan attempts the lock."""
    for args in (
        ["init", "-input=false", "-no-color"],
        ["apply", "-input=false", "-auto-approve", "-no-color"],
    ):
        result = _tofu_command(root, tofu_bin, env, runner, args)
        _require(result.returncode == 0, "OpenTofu init or initial apply failed")
    marker = root / "holder.ready"
    marker.unlink(missing_ok=True)
    try:
        holder = popen_factory(
            [
                str(tofu_bin),
                "apply",
                "-replace=terraform_data.probe",
                "-var=hold=true",
                "-input=false",
                "-auto-approve",
                "-no-color",
            ],
            cwd=str(root),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            start_new_session=True,
        )
    except OSError:
        message = "cannot start OpenTofu lock holder"
        raise ProbeAssertionError(message) from None
    try:
        _wait_holder_ready(holder, marker)
        contender = _tofu_command(
            root, tofu_bin, env, runner, ["plan", "-input=false", "-lock-timeout=0s", "-no-color"]
        )
        _require(holder.poll() is None, "holder exited before contender completed")
        _assert_contender(contender)
        holder.communicate(timeout=HOLDER_TIMEOUT)
        _require(holder.returncode == 0, "OpenTofu holder failed")
    except subprocess.TimeoutExpired:
        message = "OpenTofu holder timed out"
        raise ProbeAssertionError(message) from None
    finally:
        _stop_holder(holder)
    released = _tofu_command(
        root, tofu_bin, env, runner, ["plan", "-input=false", "-lock-timeout=0s", "-no-color"]
    )
    _require(released.returncode == 0, "post-release OpenTofu plan failed")


def _decode_base64(value: object) -> bytes:
    """Reject empty or malformed envelope components using strict base64 decoding."""
    _require(isinstance(value, str) and bool(value), "raw state missing base64 component")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        message = "raw state envelope component is not valid base64"
        raise ProbeAssertionError(message) from None


def _verify_encryption_metadata(meta: object) -> None:
    """Verify the PBKDF2 metadata shape emitted by the pinned OpenTofu configuration."""
    _require(isinstance(meta, dict) and bool(meta), "raw state missing envelope metadata")
    for value in meta.values():
        try:
            parameters = json.loads(_decode_base64(value))
        except (json.JSONDecodeError, UnicodeDecodeError):
            message = "raw state invalid key metadata JSON"
            raise ProbeAssertionError(message) from None
        _require(isinstance(parameters, dict), "raw state invalid key metadata")
        _require(
            type(parameters.get("iterations")) is int
            and parameters["iterations"] > 0
            and type(parameters.get("key_length")) is int
            and parameters["key_length"] > 0
            and parameters.get("hash_function") in ("sha256", "sha512"),
            "raw state invalid PBKDF2 metadata",
        )
        _require(bool(_decode_base64(parameters.get("salt"))), "raw state missing PBKDF2 salt")


def _verify_encrypted_state_payload(payload_text: str) -> None:
    """Require a complete v0 envelope and authenticated ciphertext, never plaintext state."""
    try:
        data = json.loads(payload_text)
    except json.JSONDecodeError:
        message = "raw state is not valid JSON"
        raise ProbeAssertionError(message) from None
    _require(isinstance(data, dict), "raw state is not an encrypted object")
    allowed = {"encrypted_data", "encryption_version", "meta", "serial", "lineage"}
    _require(set(data) <= allowed, "raw state contains plaintext or unknown state fields")
    _require(data.get("encryption_version") == "v0", "raw state invalid encryption version")
    _verify_encryption_metadata(data.get("meta"))
    ciphertext = _decode_base64(data.get("encrypted_data"))
    _require(len(ciphertext) > MIN_CIPHERTEXT_BYTES, "raw state ciphertext is too short")


def _destroy_and_cleanup_tofu(
    root: Path,
    tofu_bin: Path,
    env: dict[str, str],
    runner: TofuRunner,
    cleanup: Callable[[], None],
) -> None:
    """Require successful destroy before deleting exact state versions, never live locks."""
    result = _tofu_command(
        root, tofu_bin, env, runner, ["destroy", "-input=false", "-auto-approve", "-no-color"]
    )
    _require(result.returncode == 0, "OpenTofu destroy failed; cleanup remains pending")
    cleanup()


def _probe_environment(creds: Credentials, ca_cert: Path | None) -> dict[str, str]:
    """Exclude ambient Terraform/AWS overrides, credentials and diagnostic log settings."""
    allowed = ("PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT")
    env = {name: os.environ[name] for name in allowed if name in os.environ}
    env.update(
        AWS_ACCESS_KEY_ID=creds.access_key,
        AWS_SECRET_ACCESS_KEY=creds.secret_key,
        AWS_EC2_METADATA_DISABLED="true",
        TF_IN_AUTOMATION="1",
        TF_VAR_passphrase=uuid.uuid4().hex + uuid.uuid4().hex,
    )
    if ca_cert:
        env["AWS_CA_BUNDLE"] = str(ca_cert)
    return env


def run_tofu_probe(
    creds: Credentials,
    *,
    tofu_bin: Path,
    endpoint: str | None = None,
    ca_cert: Path | None = None,
    runner: TofuRunner | None = None,
) -> list[str]:
    """Explicitly invoked live probe; temporary keys remain reported on any failed cleanup."""
    _validate_credentials(creds)
    target = _validate_target(endpoint or creds.endpoint, creds.bucket, creds.region)
    tofu_bin = tofu_bin.resolve(strict=True)
    if ca_cert is not None:
        ca_cert = ca_cert.resolve(strict=True)
    verify_file_sha256(tofu_bin, PINNED_TOFU_SHA256_LINUX_AMD64)
    exec_runner = runner or subprocess.run
    key_id = f"selftest/{uuid.uuid4().hex}/terraform.tfstate"
    print(f"probe-owned state key (retain for interrupted-run cleanup): {key_id}", flush=True)
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        _setup_tofu_workspace(root, creds.bucket, key_id, creds.region, target)
        env = _probe_environment(creds, ca_cert)
        version = _tofu_command(root, tofu_bin, env, exec_runner, ["version", "-json"])
        _require(version.returncode == 0, "OpenTofu version command failed")
        _verify_tofu_version(version.stdout)
        try:
            _run_tofu_concurrency_probe(root, tofu_bin, env, exec_runner)
            status, body = _s3_request([f"{target}/{creds.bucket}/{key_id}"], creds, ca_cert)
            _require(status == "200", "cannot inspect raw encrypted remote state")
            _verify_encrypted_state_payload(body)
        finally:
            try:
                _destroy_and_cleanup_tofu(
                    root,
                    tofu_bin,
                    env,
                    exec_runner,
                    lambda: _cleanup_versions(target, creds, key_id, ca_cert),
                )
            except (ProbeAssertionError, OSError) as error:
                message = f"probe cleanup failed; retain probe key for recovery: {key_id}"
                raise ProbeAssertionError(message) from error
    return [
        "verified OpenTofu 1.13.0 binary and version",
        "live lock refusal, holder success and post-release plan verified",
        "raw S3 encrypted envelope verified; probe state versions deleted",
        "OpenTofu-owned lock history may remain; no lock objects manually deleted",
    ]


def _verify_tofu_version(stdout: str) -> None:
    """Require valid JSON naming the exact pinned OpenTofu release."""
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        message = "OpenTofu version output is not valid JSON"
        raise ProbeAssertionError(message) from None
    _require(
        isinstance(parsed, dict) and parsed.get("terraform_version") == PINNED_TOFU_VERSION,
        "OpenTofu version is not the pinned release",
    )


class _StubS3Responder:
    """Deterministic offline curl responder for S3 probe selftests."""

    def __init__(self) -> None:
        self.put_count = 0
        self.deleted = False

    def _version_list_response(self, url: str) -> tuple[int, str]:
        if self.deleted:
            body = "<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"
            return 0, f"{body}\n200"
        key = url.split("prefix=", 1)[1].split("&", 1)[0]
        body = (
            "<ListVersionsResult><IsTruncated>false</IsTruncated>"
            f"<Version><Key>{key}</Key><VersionId>v1</VersionId></Version>"
            "</ListVersionsResult>"
        )
        return 0, f"{body}\n200"

    def __call__(
        self, args: list[str], _ak: str, _sk: str, _ca: Path | None
    ) -> tuple[int, str]:
        url = args[-1]
        if "?versioning=" in url:
            body = (
                ""
                if "-X" in args
                else "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
            )
            return 0, f"{body}\n200"
        if "list-type=2" in url:
            return 0, "\n200" if "/ra8-state?" in url else "\n403"
        if "If-None-Match: *" in args:
            self.put_count += 1
            return 0, "\n200" if self.put_count == 1 else "\n412"
        if "&versions=" in url:
            return self._version_list_response(url)
        if "-X" in args and "DELETE" in args:
            self.deleted = True
            return 0, "\n204"
        return 1, ""


def _selftest() -> list[str]:
    """Verify target/version/envelope validation and offline S3 probe flows."""
    failures: list[str] = []
    if _validate_target("https://s3.example.test/", "ra8-state", "us-east-1") != (
        "https://s3.example.test"
    ):
        failures.append("_validate_target rejected valid HTTPS endpoint")
    for bad_ep, bad_bkt, label in (
        ("http://s3.example.test", "ra8-state", "non-loopback HTTP"),
        ("https://s3.example.test", "bad..bucket", "consecutive-dot bucket"),
        ("https://user:pw@s3.example.test", "ra8-state", "URL credentials"),
    ):
        try:
            _validate_target(bad_ep, bad_bkt, "us-east-1")
        except ProbeAssertionError:
            pass
        else:
            failures.append(f"_validate_target accepted {label}")

    _verify_tofu_version(json.dumps({"terraform_version": PINNED_TOFU_VERSION}))
    for bad_ver in ("not json", "[]", json.dumps({"terraform_version": "0.0.0"})):
        try:
            _verify_tofu_version(bad_ver)
        except ProbeAssertionError:
            pass
        else:
            failures.append(f"_verify_tofu_version accepted {bad_ver!r}")

    stub_tok = uuid.uuid4().hex
    creds = Credentials(
        admin_access_key="adminkey1",
        admin_secret_key=stub_tok,
        access_key="writerkey1",
        secret_key=stub_tok,
        bucket="ra8-state",
        region="us-east-1",
        endpoint="http://127.0.0.1:9000",
    )
    try:
        _cleanup_versions("http://127.0.0.1:9000", creds, "prod/terraform.tfstate", None)
    except ProbeAssertionError:
        pass
    else:
        failures.append("_cleanup_versions allowed non-probe key")

    responder = _StubS3Responder()
    expected_steps = 3
    probe_lines = run_s3_probe(creds, runner=responder)
    if len(probe_lines) != expected_steps or not responder.deleted:
        failures.append(f"offline run_s3_probe did not complete cleanly: {probe_lines!r}")
    return failures


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic offline --selftest execution."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="run S3/OpenTofu plane probe validation self-tests",
    )
    args = parser.parse_args(argv)
    if not args.selftest:
        parser.error("use --selftest (or import this helper module)")
    failures = _selftest()
    if failures:
        for failure in failures:
            print(f"ra8ci_plane_probes: {failure}", file=sys.stderr)
        return 1
    print("ra8ci_plane_probes.py --selftest: ALL PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
