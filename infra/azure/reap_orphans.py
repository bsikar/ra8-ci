#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Reap orphaned or aged Azure runner VMs, NICs, disks, and public IPs.

Scans resource groups matching ``rg-ra8ci-runners-*`` for resources tagged
``managed-by=ra8-ci``. Deletes any VM older than ``max_age_minutes`` (default
90) and any NIC, managed disk, or public IP that is either older than
``max_age_minutes`` or unattached for longer than ``unattached_age_minutes``
(default 15). Defaults to dry-run; pass ``--apply`` to mutate Azure.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import os
import stat
import sys
import tempfile
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

DEFAULT_SP_FILE = Path("/etc/ra8-ci/azure-sp.json")
DEFAULT_RG_PREFIX = "rg-ra8ci-runners-"
DEFAULT_MAX_AGE_MINUTES = 90
DEFAULT_UNATTACHED_AGE_MINUTES = 15
MANAGED_TAG_KEY = "managed-by"
MANAGED_TAG_VALUE = "ra8-ci"
ARM_HOST = "management.azure.com"
ARM_ROOT = f"https://{ARM_HOST}"
AUTH_HOST = "login.microsoftonline.com"
ALLOWED_HTTPS_HOSTS = frozenset({ARM_HOST, AUTH_HOST})
MAX_PAGINATION_PAGES = 100
MAX_RESPONSE_BYTES = 16 * 1024 * 1024

API_VERSIONS = {
    "rg": "2024-03-01",
    "vm": "2024-07-01",
    "nic": "2024-03-01",
    "disk": "2024-03-02",
    "pip": "2024-03-01",
}

KIND_ORDER = ("vm", "nic", "disk", "pip")
HTTP_OK_MIN = 200
HTTP_OK_MAX = 299
HTTP_NOT_FOUND = 404


class ReaperError(RuntimeError):
    """Raised when configuration, authentication, or Azure API calls fail."""


@dataclasses.dataclass(frozen=True)
class SPCredentials:
    """Service principal credentials loaded from a mode-0600 JSON file."""

    tenant_id: str
    subscription_id: str
    client_id: str
    client_secret: str


@dataclasses.dataclass(frozen=True)
class ReapPolicy:
    """Retention thresholds and behavior flags for orphan evaluation."""

    max_age_minutes: int = DEFAULT_MAX_AGE_MINUTES
    unattached_age_minutes: int = DEFAULT_UNATTACHED_AGE_MINUTES
    reap_missing_timestamp: bool = False


@dataclasses.dataclass(frozen=True)
class ReapCandidate:
    """Single Azure resource evaluated by the reaper."""

    kind: str
    resource_id: str
    name: str
    resource_group: str
    age_minutes: float | None
    attached: bool
    reason: str
    should_delete: bool


def load_sp_credentials(path: Path) -> SPCredentials:
    """Load and permission-check SP credentials JSON without logging secrets."""
    try:
        info = path.lstat()
    except OSError as exc:
        msg = f"cannot stat SP credentials file {path}: {exc}"
        raise ReaperError(msg) from exc
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
        msg = f"{path} must be a regular file with mode 0600 or 0400"
        raise ReaperError(msg)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        msg = f"invalid SP credentials JSON at {path}: {exc}"
        raise ReaperError(msg) from exc
    required = ("tenant_id", "subscription_id", "client_id", "client_secret")
    missing = [key for key in required if not str(data.get(key, "")).strip()]
    if missing:
        msg = f"missing SP credential fields: {', '.join(missing)}"
        raise ReaperError(msg)
    return SPCredentials(
        tenant_id=str(data["tenant_id"]).strip(),
        subscription_id=str(data["subscription_id"]).strip(),
        client_id=str(data["client_id"]).strip(),
        client_secret=str(data["client_secret"]).strip(),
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
    """Return the resource creation timestamp from tags, properties, or systemData."""
    tags = resource.get("tags") or {}
    props = resource.get("properties") or {}
    sys_data = resource.get("systemData") or {}
    candidates = (
        tags.get("created-at"),
        tags.get("created_at"),
        props.get("timeCreated"),
        sys_data.get("createdAt"),
    )
    for item in candidates:
        parsed = parse_timestamp(item)
        if parsed is not None:
            return parsed
    return None


def is_managed_resource(resource: dict[str, Any]) -> bool:
    """Return whether the resource carries the managed-by=ra8-ci tag."""
    tags = resource.get("tags") or {}
    return str(tags.get(MANAGED_TAG_KEY, "")).strip() == MANAGED_TAG_VALUE


def is_attached(kind: str, resource: dict[str, Any]) -> bool:
    """Return whether a NIC, disk, or PIP is currently attached."""
    props = resource.get("properties") or {}
    if kind == "vm":
        return True
    if kind == "nic":
        return bool((props.get("virtualMachine") or {}).get("id"))
    if kind == "disk":
        state = str(props.get("diskState") or "")
        return bool(resource.get("managedBy")) or state not in {"", "Unattached"}
    if kind == "pip":
        return bool((props.get("ipConfiguration") or {}).get("id"))
    return True


def evaluate_resource(
    *,
    kind: str,
    resource_group: str,
    resource: dict[str, Any],
    now: datetime,
    policy: ReapPolicy,
) -> ReapCandidate:
    """Evaluate whether a single Azure resource should be reaped."""
    res_id = str(resource.get("id") or "")
    name = str(resource.get("name") or "")
    attached = is_attached(kind, resource)
    if not is_managed_resource(resource):
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            resource_group=resource_group,
            age_minutes=None,
            attached=attached,
            reason="missing managed-by=ra8-ci tag",
            should_delete=False,
        )
    created = extract_created_at(resource)
    if created is None:
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            resource_group=resource_group,
            age_minutes=None,
            attached=attached,
            reason=(
                "unattached with missing created-at timestamp"
                if (not attached and policy.reap_missing_timestamp)
                else "missing created-at timestamp (skipped)"
            ),
            should_delete=(not attached and policy.reap_missing_timestamp),
        )
    age_min = max(0.0, (now - created).total_seconds() / 60.0)
    if age_min > policy.max_age_minutes:
        if kind != "vm" and attached:
            return ReapCandidate(
                kind=kind,
                resource_id=res_id,
                name=name,
                resource_group=resource_group,
                age_minutes=age_min,
                attached=True,
                reason=(
                    f"attached child deferred until parent VM delete completes "
                    f"(age {age_min:.1f}m > {policy.max_age_minutes}m)"
                ),
                should_delete=False,
            )
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            resource_group=resource_group,
            age_minutes=age_min,
            attached=attached,
            reason=f"age {age_min:.1f}m > {policy.max_age_minutes}m",
            should_delete=True,
        )
    if kind != "vm" and not attached and age_min > policy.unattached_age_minutes:
        return ReapCandidate(
            kind=kind,
            resource_id=res_id,
            name=name,
            resource_group=resource_group,
            age_minutes=age_min,
            attached=False,
            reason=f"unattached age {age_min:.1f}m > {policy.unattached_age_minutes}m",
            should_delete=True,
        )
    return ReapCandidate(
        kind=kind,
        resource_id=res_id,
        name=name,
        resource_group=resource_group,
        age_minutes=age_min,
        attached=attached,
        reason="within lease",
        should_delete=False,
    )


def sort_for_deletion(candidates: list[ReapCandidate]) -> list[ReapCandidate]:
    """Return delete-eligible candidates ordered safely: vm -> nic -> disk -> pip."""
    order = {kind: idx for idx, kind in enumerate(KIND_ORDER)}
    return sorted(
        (item for item in candidates if item.should_delete),
        key=lambda item: (order.get(item.kind, 99), item.resource_group, item.name),
    )


class ArmClient:
    """Minimal HTTPS-only ARM REST client using standard library http.client."""

    def __init__(self, creds: SPCredentials) -> None:
        """Initialize client with service principal credentials."""
        self.creds = creds
        self._token: str | None = None

    def _https_request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.hostname not in ALLOWED_HTTPS_HOSTS
        ):
            msg = f"refusing untrusted or non-HTTPS URL: {url}"
            raise ReaperError(msg)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        conn = http.client.HTTPSConnection(parsed.netloc, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                msg = f"ARM {method} {url} response exceeded {MAX_RESPONSE_BYTES} bytes"
                raise ReaperError(msg)
            raw = raw_bytes.decode("utf-8", errors="replace")
            if method == "DELETE" and resp.status == HTTP_NOT_FOUND:
                return resp.status, {}
            if not (HTTP_OK_MIN <= resp.status <= HTTP_OK_MAX):
                msg = f"ARM {method} {url} returned HTTP {resp.status}: {raw[:400]}"
                raise ReaperError(msg)
            decoded = json.loads(raw) if raw.strip() else {}
            if not isinstance(decoded, dict):
                msg = f"ARM {method} {url} returned non-object JSON"
                raise ReaperError(msg)
        except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
            msg = f"ARM {method} {url} failed: {exc}"
            raise ReaperError(msg) from exc
        else:
            return resp.status, decoded
        finally:
            conn.close()

    def _bearer_token(self) -> str:
        if self._token is not None:
            return self._token
        tenant = urllib.parse.quote(self.creds.tenant_id)
        token_url = f"https://{AUTH_HOST}/{tenant}/oauth2/v2.0/token"
        payload = urllib.parse.urlencode(
            {
                "client_id": self.creds.client_id,
                "client_secret": self.creds.client_secret,
                "grant_type": "client_credentials",
                "scope": f"{ARM_ROOT}/.default",
            }
        ).encode("utf-8")
        _, data = self._https_request(
            "POST",
            token_url,
            body=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        token = str(data.get("access_token") or "")
        if not token:
            msg = "Entra ID access response omitted bearer string"
            raise ReaperError(msg)
        self._token = token
        return token

    def list_paginated(self, path: str, api_version: str) -> list[dict[str, Any]]:
        """List all ARM items across bounded, ARM-host-pinned nextLink pages."""
        url = f"{ARM_ROOT}{path}?api-version={api_version}"
        items: list[dict[str, Any]] = []
        headers = {"Authorization": f"Bearer {self._bearer_token()}"}
        pages = 0
        while url:
            pages += 1
            if pages > MAX_PAGINATION_PAGES:
                msg = f"ARM pagination exceeded {MAX_PAGINATION_PAGES} pages"
                raise ReaperError(msg)
            parsed = urllib.parse.urlsplit(url)
            if (
                parsed.scheme != "https"
                or parsed.hostname != ARM_HOST
                or parsed.username is not None
                or parsed.password is not None
            ):
                msg = f"refusing untrusted ARM nextLink: {url}"
                raise ReaperError(msg)
            _, data = self._https_request("GET", url, headers=headers)
            page_items = data.get("value")
            if isinstance(page_items, list):
                items.extend(page_items)
            url = str(data.get("nextLink") or "")
        return items

    def delete_resource(self, candidate: ReapCandidate) -> None:
        """Delete a single ARM resource after validating its ARM resource path."""
        res_id = candidate.resource_id
        if (
            not res_id.startswith("/")
            or "@" in res_id
            or ".." in res_id.split("/")
            or any(ch.isspace() or ch in "?#" for ch in res_id)
        ):
            msg = f"refusing malformed ARM resource_id: {res_id!r}"
            raise ReaperError(msg)
        api_version = API_VERSIONS[candidate.kind]
        extra = "&forceDeletion=true" if candidate.kind == "vm" else ""
        url = f"{ARM_ROOT}{res_id}?api-version={api_version}{extra}"
        headers = {"Authorization": f"Bearer {self._bearer_token()}"}
        self._https_request("DELETE", url, headers=headers)


def scan_and_reap(
    client: ArmClient,
    *,
    rg_prefix: str,
    policy: ReapPolicy,
    apply: bool,
) -> tuple[list[ReapCandidate], list[str]]:
    """Scan runner RGs, return evaluated candidates, and optionally delete orphans."""
    sub = client.creds.subscription_id
    rgs = [
        str(rg.get("name") or "")
        for rg in client.list_paginated(f"/subscriptions/{sub}/resourcegroups", API_VERSIONS["rg"])
        if str(rg.get("name") or "").startswith(rg_prefix)
    ]
    now = datetime.now(UTC)
    candidates: list[ReapCandidate] = []
    endpoints = (
        ("vm", "Microsoft.Compute/virtualMachines", API_VERSIONS["vm"]),
        ("nic", "Microsoft.Network/networkInterfaces", API_VERSIONS["nic"]),
        ("disk", "Microsoft.Compute/disks", API_VERSIONS["disk"]),
        ("pip", "Microsoft.Network/publicIPAddresses", API_VERSIONS["pip"]),
    )
    for rg in sorted(rgs):
        for kind, provider_path, api_ver in endpoints:
            path = f"/subscriptions/{sub}/resourceGroups/{rg}/providers/{provider_path}"
            candidates.extend(
                evaluate_resource(
                    kind=kind,
                    resource_group=rg,
                    resource=res,
                    now=now,
                    policy=policy,
                )
                for res in client.list_paginated(path, api_ver)
            )

    errors: list[str] = []
    to_delete = sort_for_deletion(candidates)
    if apply:
        for item in to_delete:
            try:
                client.delete_resource(item)
            except ReaperError as exc:
                errors.append(f"{item.kind}/{item.name}: {exc}")
    return candidates, errors


def run_selftest() -> int:
    """Verify age parsing, orphan classification, ordering, and credential checks offline."""
    now = datetime(2026, 12, 9, 18, 0, 0, tzinfo=UTC)
    policy = ReapPolicy(max_age_minutes=90, unattached_age_minutes=15)

    fresh_vm = evaluate_resource(
        kind="vm",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/vm1",
            "name": "vm-fresh",
            "tags": {"managed-by": "ra8-ci", "created-at": "2026-12-09T17:15:00Z"},
        },
        now=now,
        policy=policy,
    )
    stale_vm = evaluate_resource(
        kind="vm",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/vm2",
            "name": "vm-stale",
            "tags": {"managed-by": "ra8-ci", "created-at": "2026-12-09T16:00:00Z"},
        },
        now=now,
        policy=policy,
    )
    orphan_pip = evaluate_resource(
        kind="pip",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/pip1",
            "name": "pip-orphan",
            "tags": {"managed-by": "ra8-ci", "created-at": "2026-12-09T17:40:00Z"},
            "properties": {},
        },
        now=now,
        policy=policy,
    )
    attached_pip = evaluate_resource(
        kind="pip",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/pip2",
            "name": "pip-attached",
            "tags": {"managed-by": "ra8-ci", "created-at": "2026-12-09T17:40:00Z"},
            "properties": {"ipConfiguration": {"id": "/sub/rg/nic1/ipconf"}},
        },
        now=now,
        policy=policy,
    )
    untagged_disk = evaluate_resource(
        kind="disk",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/disk1",
            "name": "disk-untagged",
            "tags": {"created-at": "2026-12-09T10:00:00Z"},
            "properties": {"diskState": "Unattached"},
        },
        now=now,
        policy=policy,
    )
    orphan_nic = evaluate_resource(
        kind="nic",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/nic1",
            "name": "nic-orphan",
            "tags": {"managed-by": "ra8-ci", "created-at": "2026-12-09T17:40:00Z"},
            "properties": {},
        },
        now=now,
        policy=policy,
    )
    stale_attached_nic = evaluate_resource(
        kind="nic",
        resource_group="rg-ra8ci-runners-centralus",
        resource={
            "id": "/sub/rg/nic2",
            "name": "nic-stale-attached",
            "tags": {"managed-by": "ra8-ci", "created-at": "2026-12-09T16:00:00Z"},
            "properties": {"virtualMachine": {"id": "/sub/rg/vm2"}},
        },
        now=now,
        policy=policy,
    )
    if stale_attached_nic.should_delete:
        print("selftest: expected stale attached NIC to be deferred", file=sys.stderr)
        return 1
    ordered = sort_for_deletion(
        [
            orphan_pip,
            fresh_vm,
            orphan_nic,
            stale_vm,
            attached_pip,
            stale_attached_nic,
            untagged_disk,
        ]
    )
    if [item.kind for item in ordered] != ["vm", "nic", "pip"]:
        print(
            f"selftest: unexpected delete order {[item.kind for item in ordered]}", file=sys.stderr
        )
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        bad_sp = Path(tmp) / "sp.json"
        bad_sp.write_text(
            '{"tenant_id":"t","subscription_id":"s","client_id":"c","client_secret":"x"}'
        )
        bad_sp.chmod(0o644)
        try:
            load_sp_credentials(bad_sp)
        except ReaperError:
            pass
        else:
            print("selftest: expected world-readable SP file rejection", file=sys.stderr)
            return 1
        bad_sp.chmod(0o600)
        creds = load_sp_credentials(bad_sp)
        if creds.client_id != "c":
            print("selftest: unexpected client_id", file=sys.stderr)
            return 1

    if not _check_arm_client_selftest():
        return 1
    print("reap_orphans.py --selftest: PASS")
    return 0


def _check_arm_client_selftest() -> bool:
    """Verify ARM host pinning, nextLink SSRF refusal, pagination cap, and resource_id guard."""
    dummy_val = f"val-{os.getpid()}"
    creds = SPCredentials(
        client_id="cid",
        client_secret=dummy_val,
        tenant_id="tid",
        subscription_id="sub",
    )
    client = ArmClient(creds)
    client._token = dummy_val  # noqa: SLF001 -- offline selftest avoids network OAuth call

    for bad_url in (
        "http://management.azure.com/subscriptions",
        "https://evil.example.test/steal",
        "https://user:pass@management.azure.com/subscriptions",
    ):
        try:
            client._https_request("GET", bad_url)  # noqa: SLF001 -- testing direct host guard
        except ReaperError:
            continue
        print(f"FAIL: accepted untrusted URL {bad_url!r}", file=sys.stderr)
        return False

    with patch.object(
        client,
        "_https_request",
        return_value=(200, {"value": [], "nextLink": "https://evil.example.test/leak"}),
    ):
        try:
            client.list_paginated("/subscriptions/sub/resourcegroups", API_VERSIONS["rg"])
        except ReaperError:
            pass
        else:
            print("FAIL: list_paginated followed off-host nextLink", file=sys.stderr)
            return False

    loop_link = f"{ARM_ROOT}/subscriptions/sub/resourcegroups?api-version=2024-03-01"
    with patch.object(
        client,
        "_https_request",
        return_value=(200, {"value": [], "nextLink": loop_link}),
    ):
        try:
            client.list_paginated("/subscriptions/sub/resourcegroups", API_VERSIONS["rg"])
        except ReaperError:
            pass
        else:
            print("FAIL: list_paginated allowed unbounded nextLink loop", file=sys.stderr)
            return False

    bad_cand = ReapCandidate(
        kind="vm",
        resource_id="@evil.example.test/vm",
        name="vm1",
        resource_group="rg1",
        age_minutes=100.0,
        attached=False,
        reason="old",
        should_delete=True,
    )
    try:
        client.delete_resource(bad_cand)
    except ReaperError:
        return True
    print("FAIL: delete_resource accepted authority-injecting resource_id", file=sys.stderr)
    return False


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for the Azure orphan reaper."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--sp-file",
        type=Path,
        default=Path(os.environ.get("RA8_CI_AZURE_SP_FILE") or DEFAULT_SP_FILE),
        help="Path to mode-0600 Azure SP credentials JSON",
    )
    parser.add_argument("--rg-prefix", default=DEFAULT_RG_PREFIX)
    parser.add_argument("--max-age-minutes", type=int, default=DEFAULT_MAX_AGE_MINUTES)
    parser.add_argument(
        "--unattached-age-minutes", type=int, default=DEFAULT_UNATTACHED_AGE_MINUTES
    )
    parser.add_argument(
        "--reap-missing-timestamp",
        action="store_true",
        help="Delete unattached managed-by=ra8-ci resources even if created-at is missing",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Report only (default)")
    mode.add_argument("--apply", action="store_true", help="Delete matched orphaned resources")
    parser.add_argument("--selftest", action="store_true", help="Run offline unit checks")
    return parser


def main() -> int:
    """Entry point for scanning and optionally deleting orphaned Azure runner resources."""
    args = build_parser().parse_args()
    if args.selftest:
        return run_selftest()
    apply = bool(args.apply)
    creds = load_sp_credentials(args.sp_file)
    client = ArmClient(creds)
    policy = ReapPolicy(
        max_age_minutes=args.max_age_minutes,
        unattached_age_minutes=args.unattached_age_minutes,
        reap_missing_timestamp=bool(args.reap_missing_timestamp),
    )
    candidates, errors = scan_and_reap(
        client,
        rg_prefix=args.rg_prefix,
        policy=policy,
        apply=apply,
    )
    action_label = "DELETE" if apply else "DRY-RUN"
    matched = sort_for_deletion(candidates)
    for item in matched:
        print(f"{action_label} {item.kind} {item.resource_group}/{item.name}: {item.reason}")
    print(
        f"Summary: scanned={len(candidates)} matched={len(matched)} "
        f"apply={apply} errors={len(errors)}"
    )
    for err in errors:
        print(f"error: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
