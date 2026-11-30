# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Offline regression tests for live-holder evidence, cleanup and encrypted envelopes."""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import stat
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ra8ci_plane_probes as probes
from ra8ci_plane_probes import (
    _cleanup_versions,
    _destroy_and_cleanup_tofu,
    _probe_conditional_put,
    _probe_environment,
    _run_curl_sigv4,
    _run_tofu_concurrency_probe,
    _s3_request,
    _validate_target,
    _verify_encrypted_state_payload,
    _version_entries,
    _wait_holder_ready,
)
from ra8ci_plane_state import Credentials, ProbeAssertionError, StateStoreError

EXPECTED_PLANS = 2
CONTENTION = (
    probes.LOCK_DIAGNOSTIC + "\noperation error S3: PutObject, "
    "StatusCode: 412, api error PreconditionFailed"
)
PRIVATE_MODE = 0o600
KEY = "selftest/" + "a" * 32 + "/terraform.tfstate"


def check(condition: bool, message: str) -> None:
    """Keep standard-library tests independent of pytest and optimization flags."""
    if not condition:
        raise AssertionError(message)


def expect_failure(action: Callable[[], object], text: str) -> None:
    """Fail if the probe accepts an unsafe result or leaks its untrusted diagnostic."""
    try:
        action()
    except StateStoreError as error:
        check(text in str(error), f"expected diagnostic: {text}; got {error}")
        check("CREDENTIAL_SENTINEL" not in str(error), "command output leaked")
    else:
        message = f"unsafe result accepted: {text}"
        raise AssertionError(message)


def creds() -> Credentials:
    """Use reserved documentation endpoint and synthetic values only."""
    admin_value = "test_admin_secret"
    client_value = "test_client_secret"
    return Credentials(
        admin_access_key="test_admin",
        admin_secret_key=admin_value,
        access_key="test_client",
        secret_key=client_value,
        bucket="test-bucket",
        region="us-east-1",
        endpoint="https://s3.example.invalid",
    )


class Holder:
    """Deterministic owned child model for failure-path coverage without network access."""

    def __init__(self, root: Path, *, status: int = 0, ready: bool = True) -> None:
        """Record child lifecycle independently of the contender runner."""
        self.returncode: int | None = None
        self.final_status = status
        self.terminated = False
        self.reaped = False
        self.pid = 123456
        if ready:
            (root / "holder.ready").write_text("ready", encoding="utf-8")

    def poll(self) -> int | None:
        """Expose whether this simulated holder is still live."""
        return self.returncode

    def communicate(self, *, timeout: float) -> tuple[str, str]:
        """Complete the holder only when the orchestration explicitly waits."""
        check(timeout > 0, "unbounded child wait")
        self.returncode = self.final_status
        self.reaped = True
        return "", ""

    def terminate(self) -> None:
        """Record that only this owned process was terminated."""
        self.terminated = True
        self.returncode = -1

    def kill(self) -> None:
        """Support bounded escalation on the fake child."""
        self.terminate()


def concurrency_case(
    *,
    contender_status: int = 1,
    diagnostic: str = CONTENTION,
    holder_status: int = 0,
    release_status: int = 0,
    early: bool = False,
) -> tuple[Callable[[], None], Holder, list[str]]:
    """Build one isolated simulated two-process execution with strict call evidence."""
    root = Path(tempfile.mkdtemp())
    holder = Holder(root, status=holder_status)
    calls: list[str] = []

    def factory(argv: list[str], **kwargs: object) -> Holder:
        check("-replace=terraform_data.probe" in argv, "holder is not a replacement")
        check(kwargs.get("start_new_session") is True, "holder has no private process group")
        calls.append("holder")
        (root / "holder.ready").write_text("ready", encoding="utf-8")
        if early:
            holder.returncode = 1
        return holder

    def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        check(kwargs.get("timeout") == probes.COMMAND_TIMEOUT, "missing command timeout")
        command = argv[1]
        calls.append(command)
        if command == "plan" and calls.count("plan") == 1:
            check(holder.poll() is None, "no live concurrent holder")
            return subprocess.CompletedProcess(argv, contender_status, "", diagnostic)
        code = release_status if command == "plan" else 0
        return subprocess.CompletedProcess(argv, code, "", "CREDENTIAL_SENTINEL")

    tofu_path = Path("tofu")

    def action() -> None:
        with patch.object(probes.os, "name", "nt"):
            try:
                _run_tofu_concurrency_probe(root, tofu_path, {}, runner, popen_factory=factory)
            finally:
                for item in root.iterdir():
                    item.unlink()
                root.rmdir()

    return action, holder, calls


def test_concurrent_holder_success() -> None:
    """A holder starts between initial apply and contender and finishes before later plan."""
    action, holder, calls = concurrency_case()
    action()
    check(calls == ["init", "apply", "holder", "plan", "plan"], "wrong concurrency order")
    check(holder.reaped and not holder.terminated, "successful holder not reaped")


def test_contender_success_is_failure() -> None:
    """The original implementation silently accepted this missing-lock condition."""
    action, holder, _ = concurrency_case(contender_status=0)
    expect_failure(action, "contender succeeded")
    check(holder.terminated and holder.reaped, "owned holder was not cleaned on error")


def test_unrelated_lock_words_are_failure() -> None:
    """A generic error mentioning locks or conditionals is not acquisition evidence."""
    action, holder, _ = concurrency_case(diagnostic="conditional network lock CREDENTIAL_SENTINEL")
    expect_failure(action, "expected lock-acquisition")
    check(holder.terminated and holder.reaped, "unrelated error left a child")


def test_lock_heading_without_conditional_failure() -> None:
    """AccessDenied and network errors during lock acquisition cannot pass as contention."""
    for reason in ("AccessDenied", "network timeout"):
        action, holder, _ = concurrency_case(diagnostic=probes.LOCK_DIAGNOSTIC + "\n" + reason)
        expect_failure(action, "not S3 conditional contention")
        check(holder.terminated and holder.reaped, "lock error left child alive")


def test_holder_failure_is_failure() -> None:
    """Lock rejection cannot conceal a failing asynchronous apply."""
    action, holder, _ = concurrency_case(holder_status=1)
    expect_failure(action, "holder failed")
    check(holder.reaped, "failed holder not reaped")


def test_release_plan_failure_is_failure() -> None:
    """Successful lock contention cannot conceal failure to release the lock."""
    action, _, calls = concurrency_case(release_status=1)
    expect_failure(action, "post-release")
    check(calls.count("plan") == EXPECTED_PLANS, "release was never tested")


def test_early_holder_exit_is_failure() -> None:
    """A stale readiness marker cannot prove the holder is alive."""
    action, holder, calls = concurrency_case(early=True)
    expect_failure(action, "before readiness")
    check(holder.reaped and "plan" not in calls, "contender ran without a live holder")


def test_readiness_timeout() -> None:
    """No readiness evidence must fail within a monotonic deadline."""
    with tempfile.TemporaryDirectory() as tmp:
        holder = Holder(Path(tmp), ready=False)
        with patch.object(probes.time, "monotonic", side_effect=[0, 0, 11]):
            expect_failure(
                lambda: _wait_holder_ready(holder, Path(tmp) / "absent"),
                "readiness timed out",
            )


def test_actual_async_holder() -> None:
    """Use a real child and marker, proving the contender runs during its lifetime."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        children: list[subprocess.Popen[str]] = []
        plans: list[int] = []

        def factory(_argv: list[str], **_kwargs: object) -> subprocess.Popen[str]:
            program = (
                "import pathlib,time; p=pathlib.Path('holder.ready'); "
                "p.write_text('ready'); time.sleep(0.4)"
            )
            child = subprocess.Popen(  # noqa: S603 -- fixed Python offline fixture
                [sys.executable, "-c", program],
                cwd=root,
                start_new_session=True,
            )
            children.append(child)
            return child

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if argv[1] == "plan":
                plans.append(len(plans))
                if len(plans) == 1:
                    check(children[0].poll() is None, "real holder was not concurrent")
                    return subprocess.CompletedProcess(argv, 1, "", CONTENTION)
            return subprocess.CompletedProcess(argv, 0, "", "")

        _run_tofu_concurrency_probe(root, Path("tofu"), {}, runner, popen_factory=factory)
        check(
            len(plans) == EXPECTED_PLANS and children[0].returncode == 0,
            "live holder/release not proven",
        )


def test_holder_timeout_cleanup() -> None:
    """Timed-out children must be terminated and reaped before cleanup proceeds."""
    action, holder, _ = concurrency_case()
    original = holder.communicate
    calls = []

    def communicate(*, timeout: float) -> tuple[str, str]:
        calls.append(timeout)
        if len(calls) == 1:
            command = "test"
            raise subprocess.TimeoutExpired(command, timeout)
        return original(timeout=timeout)

    holder.communicate = communicate
    expect_failure(action, "holder timed out")
    check(holder.terminated and holder.reaped, "timeout left owned child running")


def test_envelope_rejects_incomplete_and_plaintext() -> None:
    """Reject the old AND-condition bug and malformed/base64-short envelopes."""
    metadata = {
        "salt": "YWJjZA==",
        "iterations": 600000,
        "hash_function": "sha512",
        "key_length": 32,
    }
    valid = {
        "encryption_version": "v0",
        "meta": {"key_provider.pbkdf2.k": base64.b64encode(json.dumps(metadata).encode()).decode()},
        "encrypted_data": base64.b64encode(bytes(range(64))).decode(),
    }
    _verify_encrypted_state_payload(json.dumps(valid))
    invalid = [
        {"encryption_version": "v0"},
        {"encrypted_data": valid["encrypted_data"]},
        {**valid, "resources": []},
        {**valid, "outputs": {}},
        {**valid, "encrypted_data": "!"},
        {**valid, "encrypted_data": "YQ=="},
        {**valid, "meta": {}},
        {**valid, "encryption_version": "unknown"},
        [],
        None,
    ]
    for value in invalid:
        expect_failure(
            lambda value=value: _verify_encrypted_state_payload(json.dumps(value)),
            "raw state",
        )


def test_destroy_fail_closed() -> None:
    """Never delete state versions after a failing or timed-out destroy."""
    deleted = []

    def runner(_argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess([], 1, "", "CREDENTIAL_SENTINEL")

    expect_failure(
        lambda: _destroy_and_cleanup_tofu(
            Path(), Path("tofu"), {}, runner, lambda: deleted.append("deleted")
        ),
        "destroy failed",
    )
    check(not deleted, "deleted versions after destroy failure")


def listing(key: str, version: str = "version-1") -> str:
    """Emit a version listing containing unrelated and lock keys as adversarial noise."""
    return (
        "<ListVersionsResult><IsTruncated>false</IsTruncated>"
        f"<Version><Key>{key}</Key><VersionId>{version}</VersionId></Version>"
        f"<Version><Key>{key}.tflock</Key><VersionId>lock</VersionId></Version>"
        "<Version><Key>unrelated</Key><VersionId>other</VersionId></Version>"
        "</ListVersionsResult>"
    )


def test_cleanup_deletes_exact_versions_only() -> None:
    """Retain all unrelated keys and lock objects even under prefix listings."""
    calls: list[list[str]] = []

    def runner(argv: list[str], *_args: object) -> tuple[int, str]:
        calls.append(argv)
        if "DELETE" in argv:
            return 0, "\n204"
        body = listing(KEY) if len(calls) == 1 else listing("unrelated")
        return 0, body + "\n200"

    _cleanup_versions(creds().endpoint, creds(), KEY, None, runner)
    deletes = [args[-1] for args in calls if "DELETE" in args]
    check(
        deletes == [f"{creds().endpoint}/{creds().bucket}/{KEY}?versionId=version-1"],
        "cleanup reached an unrelated or live lock object",
    )


def test_version_listing_queries_use_sigv4_canonical_order() -> None:
    """Both cleanup listing requests must sign prefix before the explicit empty versions value."""
    expected = (
        f"{creds().endpoint}/{creds().bucket}?prefix=selftest%2F"
        + "a" * 32
        + "%2Fterraform.tfstate&versions="
    )
    urls: list[str] = []

    def runner(argv: list[str], *_args: object) -> tuple[int, str]:
        urls.append(argv[-1])
        if argv[-1] != expected:
            return 0, "SignatureDoesNotMatch\n403"
        return 0, listing("unrelated") + "\n200"

    _cleanup_versions(creds().endpoint, creds(), KEY, None, runner)
    check(urls == [expected, expected], "initial and readback listing queries are not canonical")


def test_cleanup_delete_error_and_partial_listing() -> None:
    """Reject failed DELETE, transport error and incomplete version listings."""

    def runner(argv: list[str], *_args: object) -> tuple[int, str]:
        return (0, "\n500") if "DELETE" in argv else (0, listing(KEY) + "\n200")

    expect_failure(
        lambda: _cleanup_versions(creds().endpoint, creds(), KEY, None, runner),
        "deletion failed",
    )
    expect_failure(
        lambda: _version_entries(
            "<ListVersionsResult><IsTruncated>true</IsTruncated></ListVersionsResult>", KEY
        ),
        "truncated",
    )
    expect_failure(
        lambda: _cleanup_versions(creds().endpoint, creds(), "unrelated", None, runner),
        "refusing cleanup",
    )


def test_conditional_cleanup_failure_reports_owned_key() -> None:
    """A cleanup error must identify the exact disposable key for manual recovery."""

    def runner(_argv: list[str], *_args: object) -> tuple[int, str]:
        return 0, "\n200"

    failure = ProbeAssertionError("CREDENTIAL_SENTINEL")
    key = "probe-condwrite-" + "0" * 32
    with (
        patch.object(probes.uuid, "uuid4", return_value=uuid.UUID(int=0)),
        patch.object(
            probes,
            "_cleanup_versions",
            side_effect=failure,
        ),
    ):
        expect_failure(
            lambda: _probe_conditional_put(creds().endpoint, creds().bucket, creds(), None, runner),
            key,
        )


def test_runtime_injection_and_ambient_environment() -> None:
    """Reject HCL/curl URL injection and remove ambient Terraform credential overrides."""
    for endpoint in (
        "https://s3.example.invalid/evil",
        "https://user:pass@s3.example.invalid",
        'https://s3.example.invalid/"\ncommand=bad',
        "http://192.0.2.1",
    ):
        expect_failure(
            lambda endpoint=endpoint: _validate_target(endpoint, "test-bucket", "us-east-1"),
            "endpoint",
        )
    injected = 'bad"\nurl="https://example.invalid'
    expect_failure(lambda: dataclasses.replace(creds(), secret_key=injected), "credential")
    expect_failure(
        lambda: _run_curl_sigv4([], access_key="safe", secret_key=injected), "credential"
    )
    with patch.dict(
        os.environ,
        {
            "TF_LOG": "TRACE",
            "TF_CLI_ARGS": "-lock=false",
            "AWS_PROFILE": "unsafe",
            "TF_VAR_hold": "true",
        },
    ):
        env = _probe_environment(creds(), None)
    check(
        all(key not in env for key in ("TF_LOG", "TF_CLI_ARGS", "AWS_PROFILE", "TF_VAR_hold")),
        "ambient overrides leaked into probe",
    )


def test_curl_file_permissions_and_redaction() -> None:
    """Credentials start private, never appear in argv, and stderr is never propagated."""

    def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        check(argv[1] == "-q", "ambient curlrc was not disabled as the first flag")
        config = Path(argv[argv.index("--config") + 1])
        if os.name == "posix":
            check(
                stat.S_IMODE(config.stat().st_mode) == PRIVATE_MODE, "credential file not private"
            )
        check("test_client_secret" not in " ".join(argv), "credentials appeared in argv")
        check(kwargs.get("timeout") == probes.COMMAND_TIMEOUT, "curl process wait unbounded")
        return subprocess.CompletedProcess(argv, 1, "", "CREDENTIAL_SENTINEL")

    with patch.object(probes.subprocess, "run", side_effect=runner):
        expect_failure(lambda: _s3_request([creds().endpoint], creds(), None), "transport")


def main() -> None:
    """Run all negative and lifecycle checks without live services or secret retrieval."""
    tests = [value for name, value in globals().items() if name.startswith("test_")]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
    print(f"{len(tests)} locking/probe regression tests passed")


if __name__ == "__main__":
    main()
