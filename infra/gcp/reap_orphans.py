#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Reap orphaned or aged GCP Compute Engine runner instances and disks.

Scans Compute Engine instances and disks in a GCP burst project (default
``ra8-ci-burst-example``) carrying label ``managed-by=ra8-ci``. Deletes any instance
older than ``max_age_minutes`` (default 90) and any unattached disk older than
``max_age_minutes`` or ``unattached_age_minutes`` (default 15). Defaults to
dry-run; pass ``--apply`` to mutate GCP.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from unittest.mock import patch

DEFAULT_PROJECT_ID = "ra8-ci-burst-example"
DEFAULT_CREDENTIALS_FILE = Path("/etc/ra8-ci/gcp-sa.json")
DEFAULT_MAX_AGE_MINUTES = 90
DEFAULT_UNATTACHED_AGE_MINUTES = 15
MANAGED_LABEL_KEY = "managed-by"
MANAGED_LABEL_VALUE = "ra8-ci"
COMPUTE_HOST = "compute.googleapis.com"
COMPUTE_ROOT = f"https://{COMPUTE_HOST}/compute/v1"
OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"

KIND_ORDER = ("instance", "disk")
HTTP_OK_MIN = 200
HTTP_OK_MAX = 299
OPENSSL_SIGN_TIMEOUT_SECONDS = 30
PRIVATE_KEY_MODE = 0o600
HTTP_NOT_FOUND = 404
JWT_TTL_SECONDS = 3600


class ReaperError(RuntimeError):
    """Raised when configuration, authentication, or GCP API calls fail."""


@dataclasses.dataclass(frozen=True)
class SACredentials:
    """Service account credentials loaded from a mode-0600 JSON key file."""

    client_email: str
    private_key: str
    token_uri: str = OAUTH_TOKEN_URL


@dataclasses.dataclass(frozen=True)
class ReapPolicy:
    """Retention thresholds and behavior flags for orphan evaluation."""

    max_age_minutes: int = DEFAULT_MAX_AGE_MINUTES
    unattached_age_minutes: int = DEFAULT_UNATTACHED_AGE_MINUTES
    reap_missing_timestamp: bool = False


@dataclasses.dataclass(frozen=True)
class ReapCandidate:
    """Single GCP Compute Engine resource evaluated by the reaper."""

    kind: str
    resource_id: str
    name: str
    zone: str
    age_minutes: float | None
    attached: bool
    reason: str
    should_delete: bool


class ComputeClientProto(Protocol):
    """Minimal Compute Engine API interface used by ``scan_and_reap``."""

    def list_aggregated(self, project_id: str, kind: str) -> list[tuple[str, dict[str, Any]]]:
        """Return ``(zone, resource)`` tuples for all resources of ``kind``."""
        ...

    def delete_resource(self, project_id: str, candidate: ReapCandidate) -> None:
        """Delete a single Compute Engine instance or disk."""
        ...


def load_sa_credentials(path: Path) -> SACredentials:
    """Load and permission-check GCP service account JSON without logging secrets."""
    try:
        info = path.lstat()
    except OSError as exc:
        msg = f"cannot stat GCP credentials file {path}: {exc}"
        raise ReaperError(msg) from exc
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
        msg = f"{path} must be a regular file with mode 0600 or 0400"
        raise ReaperError(msg)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"invalid GCP credentials JSON at {path}: {exc}"
        raise ReaperError(msg) from exc
    if not isinstance(data, dict):
        msg = f"invalid GCP credentials JSON object at {path}"
        raise ReaperError(msg)
    client_email = str(data.get("client_email", "")).strip()
    private_key = str(data.get("private_key", "")).strip()
    token_uri = str(data.get("token_uri", "")).strip() or OAUTH_TOKEN_URL
    if not client_email or not private_key:
        msg = "missing service account fields: client_email or private_key"
        raise ReaperError(msg)
    return SACredentials(
        client_email=client_email,
        private_key=private_key,
        token_uri=token_uri,
    )


def parse_timestamp(raw: str | None) -> datetime | None:
    """Parse an ISO-8601 / RFC3339 timestamp into UTC."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def extract_created_at(resource: dict[str, Any]) -> datetime | None:
    """Return the resource creation timestamp from labels or creationTimestamp."""
    labels = resource.get("labels") or {}
    candidates = (
        labels.get("created-at"),
        labels.get("created_at"),
        resource.get("creationTimestamp"),
    )
    for item in candidates:
        parsed = parse_timestamp(item)
        if parsed is not None:
            return parsed
    return None


def is_managed_resource(resource: dict[str, Any]) -> bool:
    """Return whether the resource carries the ``managed-by=ra8-ci`` label."""
    labels = resource.get("labels") or {}
    return str(labels.get(MANAGED_LABEL_KEY, "")).strip() == MANAGED_LABEL_VALUE


def is_attached(kind: str, resource: dict[str, Any]) -> bool:
    """Return whether a GCP resource is currently attached to a VM."""
    if kind == "instance":
        return True
    if kind == "disk":
        users = resource.get("users")
        return isinstance(users, list) and len(users) > 0
    return True


def evaluate_resource(
    *,
    kind: str,
    zone: str,
    resource: dict[str, Any],
    now: datetime,
    policy: ReapPolicy,
) -> ReapCandidate:
    """Evaluate whether a single Compute Engine instance or disk should be reaped."""
    res_id = str(resource.get("selfLink") or resource.get("id") or "")
    name = str(resource.get("name") or "")
    attached = is_attached(kind, resource)
    if not is_managed_resource(resource):
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            zone=zone,
            age_minutes=None,
            attached=attached,
            reason="missing managed-by=ra8-ci label",
            should_delete=False,
        )
    created = extract_created_at(resource)
    if created is None:
        should_reap = not attached and policy.reap_missing_timestamp
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            zone=zone,
            age_minutes=None,
            attached=attached,
            reason=(
                "unattached with missing creation timestamp"
                if should_reap
                else "missing creation timestamp (skipped)"
            ),
            should_delete=should_reap,
        )
    age_min = max(0.0, (now - created).total_seconds() / 60.0)
    if age_min > policy.max_age_minutes:
        if kind != "instance" and attached:
            return ReapCandidate(
                kind=kind,
                resource_id=res_id,
                name=name,
                zone=zone,
                age_minutes=age_min,
                attached=True,
                reason=(
                    f"attached disk deferred until parent instance delete completes "
                    f"(age {age_min:.1f}m > {policy.max_age_minutes}m)"
                ),
                should_delete=False,
            )
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            zone=zone,
            age_minutes=age_min,
            attached=attached,
            reason=f"age {age_min:.1f}m > {policy.max_age_minutes}m",
            should_delete=True,
        )
    if kind != "instance" and not attached and age_min > policy.unattached_age_minutes:
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            zone=zone,
            age_minutes=age_min,
            attached=False,
            reason=f"unattached age {age_min:.1f}m > {policy.unattached_age_minutes}m",
            should_delete=True,
        )
    return ReapCandidate(
        kind=kind,
        resource_id=res_id,
        name=name,
        zone=zone,
        age_minutes=age_min,
        attached=attached,
        reason="within lease",
        should_delete=False,
    )


def sort_for_deletion(candidates: list[ReapCandidate]) -> list[ReapCandidate]:
    """Return delete-eligible candidates ordered safely: instance -> disk."""
    order = {kind: idx for idx, kind in enumerate(KIND_ORDER)}
    return sorted(
        (item for item in candidates if item.should_delete),
        key=lambda item: (order.get(item.kind, 99), item.zone, item.name),
    )


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_jwt_rs256(signing_input: bytes, private_key_pem: str) -> str:
    openssl = shutil.which("openssl") or "/usr/bin/openssl"
    if not Path(openssl).is_file():
        msg = "openssl binary not found for service-account JWT signing"
        raise ReaperError(msg)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        tmp_dir.chmod(0o700)
        key_path = tmp_dir / "sa.key"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(key_path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(private_key_pem)
        try:
            proc = subprocess.run(  # noqa: S603 -- fixed openssl binary and temp key path
                [openssl, "dgst", "-sha256", "-sign", str(key_path)],
                input=signing_input,
                capture_output=True,
                check=False,
                timeout=OPENSSL_SIGN_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            msg = f"openssl JWT sign failed: {exc}"
            raise ReaperError(msg) from exc
    if proc.returncode != 0:
        err_text = proc.stderr.decode("utf-8", errors="replace").strip()
        msg = f"openssl JWT sign failed (rc={proc.returncode}): {err_text}"
        raise ReaperError(msg)
    return _b64url(proc.stdout)


class GcpComputeClient:
    """Minimal HTTPS-only GCP Compute Engine REST client using stdlib http.client."""

    def __init__(
        self,
        creds: SACredentials | None = None,
        *,
        access_token: str | None = None,
    ) -> None:
        """Initialize client with service account credentials or an explicit token."""
        if creds is None and not access_token:
            msg = "either service account credentials or access_token is required"
            raise ReaperError(msg)
        self.creds = creds
        self._token = access_token.strip() if access_token else None

    def _https_request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.netloc:
            msg = f"refusing non-HTTPS URL: {url}"
            raise ReaperError(msg)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        conn = http.client.HTTPSConnection(parsed.netloc, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if method == "DELETE" and resp.status == HTTP_NOT_FOUND:
                return resp.status, {}
            if not (HTTP_OK_MIN <= resp.status <= HTTP_OK_MAX):
                msg = f"GCP {method} {url} returned HTTP {resp.status}: {raw[:400]}"
                raise ReaperError(msg)
            return resp.status, (json.loads(raw) if raw.strip() else {})
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
            msg = f"GCP {method} {url} failed: {exc}"
            raise ReaperError(msg) from exc
        finally:
            conn.close()

    def _bearer_token(self) -> str:
        if self._token is not None:
            return self._token
        if self.creds is None:
            msg = "service account credentials unavailable for token exchange"
            raise ReaperError(msg)
        now = int(time.time())
        header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8"))
        claims = _b64url(
            json.dumps(
                {
                    "iss": self.creds.client_email,
                    "scope": CLOUD_PLATFORM_SCOPE,
                    "aud": self.creds.token_uri,
                    "iat": now,
                    "exp": now + JWT_TTL_SECONDS,
                }
            ).encode("utf-8")
        )
        signing_input = f"{header}.{claims}".encode("ascii")
        signature = _sign_jwt_rs256(signing_input, self.creds.private_key)
        assertion = f"{header}.{claims}.{signature}"
        payload = urllib.parse.urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            }
        ).encode("utf-8")
        _, data = self._https_request(
            "POST",
            self.creds.token_uri,
            body=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        token = str(data.get("access_token") or "")
        if not token:
            msg = "Google OAuth2 response omitted access_token"
            raise ReaperError(msg)
        self._token = token
        return token

    def list_aggregated(self, project_id: str, kind: str) -> list[tuple[str, dict[str, Any]]]:
        """List all zonal instances or disks across aggregatedList pages."""
        collection = "instances" if kind == "instance" else "disks"
        list_key = "instances" if kind == "instance" else "disks"
        proj = urllib.parse.quote(project_id, safe="")
        base_url = f"{COMPUTE_ROOT}/projects/{proj}/aggregated/{collection}"
        headers = {"Authorization": f"Bearer {self._bearer_token()}"}
        results: list[tuple[str, dict[str, Any]]] = []
        page_token = ""
        while True:
            url = base_url
            if page_token:
                url = f"{base_url}?pageToken={urllib.parse.quote(page_token, safe='')}"
            _, data = self._https_request("GET", url, headers=headers)
            raw_items = data.get("items")
            items = raw_items if isinstance(raw_items, dict) else {}
            for scope_key, scoped in items.items():
                if not isinstance(scoped, dict):
                    continue
                entries = scoped.get(list_key)
                if not isinstance(entries, list) or not entries:
                    continue
                scope_zone = (
                    str(scope_key).rsplit("/", 1)[-1] if str(scope_key).startswith("zones/") else ""
                )
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    zone = scope_zone or str(entry.get("zone") or "").rsplit("/", 1)[-1]
                    if zone:
                        results.append((zone, entry))
            page_token = str(data.get("nextPageToken") or "")
            if not page_token:
                break
        return results

    def delete_resource(self, project_id: str, candidate: ReapCandidate) -> None:
        """Delete a single zonal Compute Engine instance or disk."""
        collection = "instances" if candidate.kind == "instance" else "disks"
        proj = urllib.parse.quote(project_id, safe="")
        zone = urllib.parse.quote(candidate.zone, safe="")
        name = urllib.parse.quote(candidate.name, safe="")
        url = f"{COMPUTE_ROOT}/projects/{proj}/zones/{zone}/{collection}/{name}"
        headers = {"Authorization": f"Bearer {self._bearer_token()}"}
        self._https_request("DELETE", url, headers=headers)


def scan_and_reap(
    client: ComputeClientProto,
    *,
    project_id: str,
    policy: ReapPolicy,
    apply: bool,
    now: datetime | None = None,
) -> tuple[list[ReapCandidate], list[str]]:
    """Scan instances and disks in ``project_id`` and optionally delete orphans."""
    current = now if now is not None else datetime.now(UTC)
    candidates: list[ReapCandidate] = []
    errors: list[str] = []

    for kind in KIND_ORDER:
        try:
            entries = client.list_aggregated(project_id, kind)
        except ReaperError as exc:
            errors.append(f"list {kind} in {project_id}: {exc}")
            continue
        for zone, resource in entries:
            candidates.append(
                evaluate_resource(
                    kind=kind,
                    zone=zone,
                    resource=resource,
                    now=current,
                    policy=policy,
                )
            )

    if apply:
        for item in sort_for_deletion(candidates):
            try:
                client.delete_resource(project_id, item)
            except ReaperError as exc:
                errors.append(f"delete {item.kind} {item.zone}/{item.name}: {exc}")
    return candidates, errors


class _FakeComputeClient:
    """In-memory fake Compute Engine client for offline selftests."""

    def __init__(self) -> None:
        self.deleted: list[tuple[str, str, str]] = []
        self.instances: list[tuple[str, dict[str, Any]]] = [
            (
                "us-central1-a",
                {
                    "id": "101",
                    "name": "ra8-gcp-stale",
                    "labels": {"managed-by": "ra8-ci"},
                    "creationTimestamp": "2026-12-09T16:00:00.000Z",
                },
            ),
            (
                "us-central1-b",
                {
                    "id": "102",
                    "name": "ra8-gcp-fresh",
                    "labels": {"managed-by": "ra8-ci"},
                    "creationTimestamp": "2026-12-09T17:45:00.000Z",
                },
            ),
            (
                "us-central1-c",
                {
                    "id": "103",
                    "name": "dev-unmanaged",
                    "labels": {"managed-by": "dev"},
                    "creationTimestamp": "2026-12-09T10:00:00.000Z",
                },
            ),
        ]
        self.disks: list[tuple[str, dict[str, Any]]] = [
            (
                "us-central1-a",
                {
                    "id": "201",
                    "name": "disk-orphan-stale",
                    "labels": {"managed-by": "ra8-ci"},
                    "creationTimestamp": "2026-12-09T16:00:00.000Z",
                },
            ),
            (
                "us-central1-a",
                {
                    "id": "202",
                    "name": "disk-orphan-unattached-25m",
                    "labels": {"managed-by": "ra8-ci"},
                    "creationTimestamp": "2026-12-09T17:35:00.000Z",
                },
            ),
            (
                "us-central1-b",
                {
                    "id": "203",
                    "name": "disk-orphan-fresh",
                    "labels": {"managed-by": "ra8-ci"},
                    "creationTimestamp": "2026-12-09T17:55:00.000Z",
                },
            ),
            (
                "us-central1-b",
                {
                    "id": "204",
                    "name": "disk-attached-stale",
                    "labels": {"managed-by": "ra8-ci"},
                    "creationTimestamp": "2026-12-09T16:00:00.000Z",
                    "users": ["projects/p/zones/us-central1-b/instances/ra8-gcp-fresh"],
                },
            ),
            (
                "us-central1-c",
                {
                    "id": "205",
                    "name": "disk-unmanaged",
                    "labels": {"managed-by": "other"},
                    "creationTimestamp": "2026-12-09T10:00:00.000Z",
                },
            ),
        ]

    def list_aggregated(self, project_id: str, kind: str) -> list[tuple[str, dict[str, Any]]]:
        _ = project_id
        return self.instances if kind == "instance" else self.disks

    def delete_resource(self, project_id: str, candidate: ReapCandidate) -> None:
        self.deleted.append((project_id, candidate.kind, f"{candidate.zone}/{candidate.name}"))


def _check_credentials_selftest() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        bad_sa = Path(tmp) / "sa.json"
        bad_sa.write_text(
            '{"client_email":"sa@example.iam.gserviceaccount.com","private_key":"PEM"}',
            encoding="utf-8",
        )
        bad_sa.chmod(0o644)
        try:
            load_sa_credentials(bad_sa)
        except ReaperError:
            pass
        else:
            print("selftest: expected world-readable SA file rejection", file=sys.stderr)
            return False
        bad_sa.chmod(0o600)
        creds = load_sa_credentials(bad_sa)
        if creds.client_email != "sa@example.iam.gserviceaccount.com":
            print("selftest: unexpected client_email", file=sys.stderr)
            return False
    return True


def run_selftest() -> int:
    """Verify age evaluation, label filtering, disk deferral, delete order, and perms."""
    now = datetime(2026, 12, 9, 18, 0, 0, tzinfo=UTC)
    policy = ReapPolicy(max_age_minutes=90, unattached_age_minutes=15)
    fake = _FakeComputeClient()

    candidates, errors = scan_and_reap(
        fake,
        project_id="ra8-ci-burst-example",
        policy=policy,
        apply=False,
        now=now,
    )
    if errors or fake.deleted:
        print("selftest: dry-run should not delete or error", file=sys.stderr)
        return 1

    ordered = sort_for_deletion(candidates)
    got = [(item.kind, item.name) for item in ordered]
    expected = [
        ("instance", "ra8-gcp-stale"),
        ("disk", "disk-orphan-stale"),
        ("disk", "disk-orphan-unattached-25m"),
    ]
    if got != expected:
        print(f"selftest: unexpected delete plan {got} != {expected}", file=sys.stderr)
        return 1

    _, apply_errors = scan_and_reap(
        fake,
        project_id="ra8-ci-burst-example",
        policy=policy,
        apply=True,
        now=now,
    )
    if apply_errors:
        print(f"selftest: unexpected apply errors {apply_errors}", file=sys.stderr)
        return 1
    expected_deleted = [
        ("ra8-ci-burst-example", "instance", "us-central1-a/ra8-gcp-stale"),
        ("ra8-ci-burst-example", "disk", "us-central1-a/disk-orphan-stale"),
        ("ra8-ci-burst-example", "disk", "us-central1-a/disk-orphan-unattached-25m"),
    ]
    if fake.deleted != expected_deleted:
        print(f"selftest: unexpected deleted order {fake.deleted}", file=sys.stderr)
        return 1

    if not _check_credentials_selftest() or not _check_sign_jwt_selftest():
        return 1

    print("reap_orphans.py --selftest: PASS")
    return 0


def _check_sign_jwt_selftest() -> bool:
    """Verify atomic mode-0600 temp key creation and openssl timeout handling."""

    def _timeout_openssl(argv: list[str], **kwargs: object) -> object:
        if kwargs.get("timeout") != OPENSSL_SIGN_TIMEOUT_SECONDS:
            msg = "openssl subprocess call missing expected timeout"
            raise AssertionError(msg)
        key_file = Path(argv[-1])
        if stat.S_IMODE(key_file.lstat().st_mode) != PRIVATE_KEY_MODE:
            msg = "temporary SA key file must be created mode 0600"
            raise AssertionError(msg)
        raise subprocess.TimeoutExpired(argv, OPENSSL_SIGN_TIMEOUT_SECONDS)

    with patch.object(subprocess, "run", side_effect=_timeout_openssl):
        try:
            _sign_jwt_rs256(b"payload", "dummy-pem")
        except ReaperError:
            return True
        print("FAIL: openssl timeout must raise ReaperError", file=sys.stderr)
        return False


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for the GCP orphan reaper."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--project",
        default=os.environ.get("RA8_CI_GCP_PROJECT_ID") or DEFAULT_PROJECT_ID,
        help="Target GCP project ID (default: RA8_CI_GCP_PROJECT_ID or ra8-ci-burst-example)",
    )
    parser.add_argument(
        "--credentials-file",
        type=Path,
        default=Path(os.environ.get("RA8_CI_GCP_CREDENTIALS_FILE") or DEFAULT_CREDENTIALS_FILE),
        help="Path to mode-0600 GCP service account JSON key",
    )
    parser.add_argument(
        "--access-token-env",
        default="",
        help="Optional env var holding an OAuth2 bearer token instead of --credentials-file",
    )
    parser.add_argument("--max-age-minutes", type=int, default=DEFAULT_MAX_AGE_MINUTES)
    parser.add_argument(
        "--unattached-age-minutes", type=int, default=DEFAULT_UNATTACHED_AGE_MINUTES
    )
    parser.add_argument(
        "--reap-missing-timestamp",
        action="store_true",
        help="Delete unattached managed-by=ra8-ci disks even if creation timestamp is missing",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Report only (default)")
    mode.add_argument("--apply", action="store_true", help="Delete matched orphaned resources")
    parser.add_argument("--selftest", action="store_true", help="Run offline unit checks")
    return parser


def main() -> int:
    """Entry point for scanning and optionally deleting orphaned GCP runner resources."""
    args = build_parser().parse_args()
    if args.selftest:
        return run_selftest()
    apply = bool(args.apply)
    if args.access_token_env:
        token = os.environ.get(args.access_token_env, "").strip()
        if not token:
            msg = f"environment variable {args.access_token_env} is empty"
            raise ReaperError(msg)
        client = GcpComputeClient(access_token=token)
    else:
        creds = load_sa_credentials(args.credentials_file)
        client = GcpComputeClient(creds)
    policy = ReapPolicy(
        max_age_minutes=args.max_age_minutes,
        unattached_age_minutes=args.unattached_age_minutes,
        reap_missing_timestamp=bool(args.reap_missing_timestamp),
    )
    candidates, errors = scan_and_reap(
        client,
        project_id=args.project,
        policy=policy,
        apply=apply,
    )
    action_label = "DELETE" if apply else "DRY-RUN"
    matched = sort_for_deletion(candidates)
    for item in matched:
        print(f"{action_label} {item.kind} {item.zone}/{item.name}: {item.reason}")
    print(
        f"Summary: project={args.project} scanned={len(candidates)} "
        f"matched={len(matched)} apply={apply} errors={len(errors)}"
    )
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
