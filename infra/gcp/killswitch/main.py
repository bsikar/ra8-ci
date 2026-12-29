# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Cloud Run function (Gen 2) billing kill-switch for the GCP burst project.

Triggered by Pub/Sub messages from a Cloud Billing budget configured with
``INCLUDE_ALL_CREDITS`` (net out-of-pocket spend). When ``costAmount > 0`` (i.e.
promotional/subscription credits have been exhausted and real spend began),
all Compute Engine instances, unattached persistent disks, and unattached
reserved external IP addresses across all zones/regions in the target project
are deleted and the billing account is unlinked from the project to hard-stop
any further charges.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import os
import sys
from collections.abc import Callable
from typing import Protocol, TypeVar

try:
    import functions_framework
    from googleapiclient import discovery
    from googleapiclient.errors import HttpError
except ImportError:
    if __name__ != "__main__":
        raise

    _FnT = TypeVar("_FnT", bound=Callable[..., object])

    class _FallbackFramework:
        @staticmethod
        def cloud_event(func: _FnT) -> _FnT:
            return func

    class _FallbackDiscovery:
        @staticmethod
        def build(*_args: object, **_kwargs: object) -> object:
            msg = "googleapiclient is unavailable in standalone selftest mode"
            raise RuntimeError(msg)

    class HttpError(Exception):  # type: ignore[no-redef]
        """Fallback exception class used only for standalone ``--selftest``."""

    functions_framework = _FallbackFramework()  # type: ignore[assignment]
    discovery = _FallbackDiscovery()  # type: ignore[assignment]


class _RequestProto(Protocol):
    def execute(self) -> dict[str, object]: ...


class _InstancesApiProto(Protocol):
    def aggregatedList(self, *, project: str) -> _RequestProto: ...  # noqa: N802
    def aggregatedList_next(  # noqa: N802
        self,
        *,
        previous_request: _RequestProto,
        previous_response: dict[str, object],
    ) -> _RequestProto | None: ...
    def delete(self, *, project: str, zone: str, instance: str) -> _RequestProto: ...


class _DisksApiProto(Protocol):
    def aggregatedList(self, *, project: str) -> _RequestProto: ...  # noqa: N802
    def aggregatedList_next(  # noqa: N802
        self,
        *,
        previous_request: _RequestProto,
        previous_response: dict[str, object],
    ) -> _RequestProto | None: ...
    def delete(self, *, project: str, zone: str, disk: str) -> _RequestProto: ...


class _AddressesApiProto(Protocol):
    def aggregatedList(self, *, project: str) -> _RequestProto: ...  # noqa: N802
    def aggregatedList_next(  # noqa: N802
        self,
        *,
        previous_request: _RequestProto,
        previous_response: dict[str, object],
    ) -> _RequestProto | None: ...
    def delete(self, *, project: str, region: str, address: str) -> _RequestProto: ...


class _ComputeClientProto(Protocol):
    def instances(self) -> _InstancesApiProto: ...


class _BillingProjectsApiProto(Protocol):
    def updateBillingInfo(  # noqa: N802
        self, *, name: str, body: dict[str, object]
    ) -> _RequestProto: ...


class _BillingClientProto(Protocol):
    def projects(self) -> _BillingProjectsApiProto: ...


class _CloudEventProto(Protocol):
    @property
    def data(self) -> dict[str, object]: ...


class MissingProjectIdError(RuntimeError):
    """Raised when TARGET_PROJECT_ID is unset in the function environment."""

    def __init__(self) -> None:
        """Initialize with a static configuration error message."""
        super().__init__("TARGET_PROJECT_ID environment variable is not set")


def _iter_aggregated_pages(
    api: _InstancesApiProto | _DisksApiProto | _AddressesApiProto,
    project_id: str,
) -> list[tuple[str, dict[str, object]]]:
    """Iterate every page of a Compute Engine ``aggregatedList`` response."""
    scoped_entries: list[tuple[str, dict[str, object]]] = []
    request: _RequestProto | None = api.aggregatedList(project=project_id)
    while request is not None:
        response = request.execute()
        raw_items = response.get("items")
        items = raw_items if isinstance(raw_items, dict) else {}
        for scope_path, scoped in items.items():
            if isinstance(scoped, dict):
                scoped_entries.append((str(scope_path), scoped))
        request = api.aggregatedList_next(previous_request=request, previous_response=response)
    return scoped_entries


def delete_all_compute_instances(compute: _ComputeClientProto, project_id: str) -> list[str]:
    """Delete all Compute Engine instances across all zones in ``project_id``."""
    deleted: list[str] = []
    instances_api = compute.instances()
    for zone_path, scoped in _iter_aggregated_pages(instances_api, project_id):
        instances = scoped.get("instances")
        if not isinstance(instances, list) or not instances:
            continue
        zone = zone_path.rsplit("/", 1)[-1]
        for inst in instances:
            if not isinstance(inst, dict) or "name" not in inst:
                continue
            name = str(inst["name"])
            try:
                instances_api.delete(project=project_id, zone=zone, instance=name).execute()
                deleted.append(f"{zone}/{name}")
            except HttpError as err:
                print(f"ERROR deleting instance {zone}/{name}: {err}")
    return deleted


def delete_unattached_disks(compute: object, project_id: str) -> list[str]:
    """Delete unattached Compute Engine persistent disks across all zones."""
    disks_fn = getattr(compute, "disks", None)
    if not callable(disks_fn):
        return []
    disks_api: _DisksApiProto = disks_fn()
    deleted: list[str] = []
    for zone_path, scoped in _iter_aggregated_pages(disks_api, project_id):
        disks = scoped.get("disks")
        if not isinstance(disks, list) or not disks:
            continue
        if not zone_path.startswith("zones/"):
            continue
        zone = zone_path.rsplit("/", 1)[-1]
        for disk in disks:
            if not isinstance(disk, dict) or "name" not in disk:
                continue
            users = disk.get("users")
            if isinstance(users, list) and len(users) > 0:
                continue
            name = str(disk["name"])
            try:
                disks_api.delete(project=project_id, zone=zone, disk=name).execute()
                deleted.append(f"{zone}/{name}")
            except HttpError as err:
                print(f"ERROR deleting unattached disk {zone}/{name}: {err}")
    return deleted


def delete_unattached_addresses(compute: object, project_id: str) -> list[str]:
    """Delete unattached reserved external IP addresses across all regions."""
    addresses_fn = getattr(compute, "addresses", None)
    if not callable(addresses_fn):
        return []
    addresses_api: _AddressesApiProto = addresses_fn()
    deleted: list[str] = []
    for region_path, scoped in _iter_aggregated_pages(addresses_api, project_id):
        addresses = scoped.get("addresses")
        if not isinstance(addresses, list) or not addresses:
            continue
        if not region_path.startswith("regions/"):
            continue
        region = region_path.rsplit("/", 1)[-1]
        for addr in addresses:
            if not isinstance(addr, dict) or "name" not in addr:
                continue
            users = addr.get("users")
            status = str(addr.get("status", "")).upper()
            if (isinstance(users, list) and len(users) > 0) or status == "IN_USE":
                continue
            name = str(addr["name"])
            try:
                addresses_api.delete(project=project_id, region=region, address=name).execute()
                deleted.append(f"{region}/{name}")
            except HttpError as err:
                print(f"ERROR deleting unattached address {region}/{name}: {err}")
    return deleted


def disable_project_billing(billing: _BillingClientProto, project_id: str) -> dict[str, object]:
    """Unlink the billing account from ``project_id`` to hard-stop spend."""
    project_name = f"projects/{project_id}"
    return (
        billing.projects()
        .updateBillingInfo(name=project_name, body={"billingAccountName": ""})
        .execute()
    )


def _parse_finite_amount(raw: object) -> float:
    """Parse a finite numeric budget amount, failing safe to ``0.0`` on bad values."""
    if isinstance(raw, bool) or not isinstance(raw, int | float | str):
        return 0.0
    try:
        amount = float(raw)
    except ValueError:
        return 0.0
    if not math.isfinite(amount):
        return 0.0
    return amount


def process_budget_payload(
    payload: dict[str, object],
    project_id: str,
    *,
    compute_client: _ComputeClientProto | None = None,
    billing_client: _BillingClientProto | None = None,
) -> str:
    """Evaluate decoded Cloud Billing budget JSON and enforce kill-switch if needed."""
    if payload.get("dryRun") is True:
        print(
            f"DRY-RUN verified for project={project_id}; "
            f"costAmount={payload.get('costAmount', 0)}; no action taken."
        )
        return "dry_run"

    cost_amount = _parse_finite_amount(payload.get("costAmount", 0))
    budget_amount = _parse_finite_amount(payload.get("budgetAmount", 0))

    if cost_amount <= 0.0:
        print(
            f"Net costAmount={cost_amount} <= 0 (budgetAmount={budget_amount}); "
            "credits still cover usage. No action taken."
        )
        return "credits_active"

    print(
        f"KILL-SWITCH TRIGGERED for {project_id}: "
        f"net costAmount={cost_amount} > 0 (budgetAmount={budget_amount})"
    )

    compute: _ComputeClientProto | None = None
    try:
        compute = (
            compute_client
            if compute_client is not None
            else discovery.build("compute", "v1", cache_discovery=False)
        )
        deleted = delete_all_compute_instances(compute, project_id)
        print(f"Deleted Compute Engine instances: {deleted}")
    except Exception as exc:  # noqa: BLE001 -- billing unlink must always execute
        print(
            f"WARNING: Compute Engine instance cleanup failed for {project_id} ({exc}); "
            "continuing kill-switch sequence.",
            file=sys.stderr,
        )

    if compute is not None:
        try:
            deleted_disks = delete_unattached_disks(compute, project_id)
            print(f"Deleted unattached Compute Engine disks: {deleted_disks}")
        except Exception as exc:  # noqa: BLE001 -- billing unlink must always execute
            print(
                f"WARNING: Unattached disk cleanup failed for {project_id} ({exc}); "
                "continuing kill-switch sequence.",
                file=sys.stderr,
            )

        try:
            deleted_addrs = delete_unattached_addresses(compute, project_id)
            print(f"Deleted unattached reserved IP addresses: {deleted_addrs}")
        except Exception as exc:  # noqa: BLE001 -- billing unlink must always execute
            print(
                f"WARNING: Unattached IP cleanup failed for {project_id} ({exc}); "
                "proceeding to disable billing.",
                file=sys.stderr,
            )

    billing: _BillingClientProto = (
        billing_client
        if billing_client is not None
        else discovery.build("cloudbilling", "v1", cache_discovery=False)
    )
    resp = disable_project_billing(billing, project_id)
    print(f"Disabled billing for {project_id}: {json.dumps(resp)}")
    return "killed"


@functions_framework.cloud_event
def handle_budget_alert(cloud_event: _CloudEventProto) -> str:
    """Pub/Sub CloudEvent entry point for Cloud Billing budget alerts."""
    event_data = cloud_event.data
    raw_msg = event_data.get("message") if isinstance(event_data, dict) else None
    if not isinstance(raw_msg, dict):
        print("Received malformed Pub/Sub message; ignoring.")
        return "empty"
    encoded = raw_msg.get("data")
    if not isinstance(encoded, str) or not encoded:
        print("Received empty Pub/Sub message; ignoring.")
        return "empty"

    try:
        payload_str = base64.b64decode(encoded, validate=True).decode("utf-8")
        payload = json.loads(payload_str)
    except (binascii.Error, UnicodeDecodeError, ValueError):
        print("Received undecodable Pub/Sub payload; ignoring.")
        return "empty"

    if not isinstance(payload, dict):
        print("Received non-object budget payload; ignoring.")
        return "empty"
    print(f"Budget alert payload: {json.dumps(payload)}")

    project_id = os.environ.get("TARGET_PROJECT_ID", "").strip()
    if not project_id:
        raise MissingProjectIdError

    return process_budget_payload(payload, project_id)


def _expect(condition: bool, message: str) -> None:
    """Raise ``AssertionError`` when a selftest expectation fails."""
    if not condition:
        raise AssertionError(message)


class _FakeExec:
    def __init__(
        self,
        result: dict[str, object],
        error: Exception | None = None,
        page_idx: int = 0,
    ) -> None:
        self._result = result
        self._error = error
        self.page_idx = page_idx

    def execute(self) -> dict[str, object]:
        if self._error is not None:
            raise self._error
        return self._result


class _FakePaginatedList:
    def __init__(self, pages: list[dict[str, object]]) -> None:
        self._pages = pages

    def aggregatedList(self, *, project: str) -> _FakeExec:  # noqa: N802
        _ = project
        return _FakeExec(self._pages[0], page_idx=0)

    def aggregatedList_next(  # noqa: N802
        self,
        *,
        previous_request: _RequestProto,
        previous_response: dict[str, object],
    ) -> _FakeExec | None:
        _ = previous_response
        next_idx = getattr(previous_request, "page_idx", 0) + 1
        if next_idx < len(self._pages):
            return _FakeExec(self._pages[next_idx], page_idx=next_idx)
        return None


class _FakeInstances(_FakePaginatedList):
    def __init__(self, *, fail_first: bool = False) -> None:
        super().__init__(
            [
                {
                    "items": {
                        "zones/us-central1-a": {
                            "instances": [{"name": "runner-1"}, {"name": "runner-2"}]
                        }
                    },
                    "nextPageToken": "p2",
                },
                {"items": {"zones/us-central1-b": {"instances": [{"name": "runner-3"}]}}},
            ]
        )
        self.deleted: list[tuple[str, str, str]] = []
        self._fail_first = fail_first

    def delete(self, *, project: str, zone: str, instance: str) -> _FakeExec:
        if self._fail_first and instance == "runner-1":
            return _FakeExec({}, error=HttpError("simulated failure"))
        self.deleted.append((project, zone, instance))
        return _FakeExec({"status": "DONE"})


class _FakeDisks(_FakePaginatedList):
    def __init__(self) -> None:
        super().__init__(
            [
                {
                    "items": {
                        "zones/us-central1-a": {
                            "disks": [
                                {"name": "attached-disk", "users": ["vm-1"]},
                                {"name": "orphan-disk-1"},
                            ]
                        }
                    },
                    "nextPageToken": "p2",
                },
                {
                    "items": {
                        "zones/us-central1-b": {"disks": [{"name": "orphan-disk-2", "users": []}]}
                    }
                },
            ]
        )
        self.deleted: list[tuple[str, str, str]] = []

    def delete(self, *, project: str, zone: str, disk: str) -> _FakeExec:
        self.deleted.append((project, zone, disk))
        return _FakeExec({"status": "DONE"})


class _FakeAddresses(_FakePaginatedList):
    def __init__(self) -> None:
        super().__init__(
            [
                {
                    "items": {
                        "regions/us-central1": {
                            "addresses": [
                                {"name": "active-ip", "status": "IN_USE", "users": ["vm-1"]},
                                {"name": "unused-ip-1", "status": "RESERVED"},
                            ]
                        }
                    },
                    "nextPageToken": "p2",
                },
                {
                    "items": {
                        "regions/us-east1": {
                            "addresses": [{"name": "unused-ip-2", "status": "RESERVED"}]
                        }
                    }
                },
            ]
        )
        self.deleted: list[tuple[str, str, str]] = []

    def delete(self, *, project: str, region: str, address: str) -> _FakeExec:
        self.deleted.append((project, region, address))
        return _FakeExec({"status": "DONE"})


class _FakeCompute:
    def __init__(self, *, fail_first: bool = False) -> None:
        self.instances_api = _FakeInstances(fail_first=fail_first)
        self.disks_api = _FakeDisks()
        self.addresses_api = _FakeAddresses()

    def instances(self) -> _FakeInstances:
        return self.instances_api

    def disks(self) -> _FakeDisks:
        return self.disks_api

    def addresses(self) -> _FakeAddresses:
        return self.addresses_api


class _FakeBillingProjects:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def updateBillingInfo(self, *, name: str, body: dict[str, object]) -> _FakeExec:  # noqa: N802
        self.calls.append((name, body))
        return _FakeExec({"billingAccountName": "", "billingEnabled": False})


class _FakeBilling:
    def __init__(self) -> None:
        self.projects_api = _FakeBillingProjects()

    def projects(self) -> _FakeBillingProjects:
        return self.projects_api


class _FakeCloudEvent:
    def __init__(self, data: dict[str, object]) -> None:
        self._data = data

    @property
    def data(self) -> dict[str, object]:
        return self._data


def _test_amounts_and_payloads() -> None:
    """Verify safe finite amount parsing, pagination, and resource cleanup."""
    for bad in (True, False, None, "nan", "NaN", "inf", "-inf", "not-a-num", [1]):
        _expect(_parse_finite_amount(bad) == 0.0, f"expected 0.0 for {bad!r}")
    expected_amount = 0.25
    _expect(_parse_finite_amount("0.25") == expected_amount, "numeric string should parse")

    compute = _FakeCompute()
    billing = _FakeBilling()
    for bad_cost in (True, "nan", "inf", "corrupt"):
        res = process_budget_payload(
            {"costAmount": bad_cost, "budgetAmount": 1.0},
            "ra8-ci-example",
            compute_client=compute,
            billing_client=billing,
        )
        _expect(res == "credits_active", f"bad cost {bad_cost!r} must not trigger kill-switch")
    _expect(not compute.instances_api.deleted and not billing.projects_api.calls, "no side effects")

    partial_compute = _FakeCompute(fail_first=True)
    res_kill = process_budget_payload(
        {"costAmount": "0.05", "budgetAmount": 1.0},
        "ra8-ci-example",
        compute_client=partial_compute,
        billing_client=billing,
    )
    _expect(res_kill == "killed", "positive spend must trigger kill-switch")
    _expect(
        partial_compute.instances_api.deleted
        == [
            ("ra8-ci-example", "us-central1-a", "runner-2"),
            ("ra8-ci-example", "us-central1-b", "runner-3"),
        ],
        "HttpError on one VM must not block deleting remaining paginated VMs",
    )
    _expect(
        partial_compute.disks_api.deleted
        == [
            ("ra8-ci-example", "us-central1-a", "orphan-disk-1"),
            ("ra8-ci-example", "us-central1-b", "orphan-disk-2"),
        ],
        "unattached disks across paginated zones must be deleted",
    )
    _expect(
        partial_compute.addresses_api.deleted
        == [
            ("ra8-ci-example", "us-central1", "unused-ip-1"),
            ("ra8-ci-example", "us-east1", "unused-ip-2"),
        ],
        "unattached reserved IPs across paginated regions must be deleted",
    )
    _expect(
        billing.projects_api.calls == [("projects/ra8-ci-example", {"billingAccountName": ""})],
        "billing must be unlinked",
    )


def _test_cloud_events() -> None:
    """Verify malformed Pub/Sub events return empty and valid dry-run succeeds."""
    for bad_data in ("!!!not-base64!!!", base64.b64encode(b"\xff\xfe").decode("ascii")):
        event = _FakeCloudEvent({"message": {"data": bad_data}})
        _expect(handle_budget_alert(event) == "empty", "corrupt message must return empty")
    bad_json = base64.b64encode(b"{invalid").decode("ascii")
    res_json = handle_budget_alert(_FakeCloudEvent({"message": {"data": bad_json}}))
    _expect(res_json == "empty", "bad json must return empty")
    non_dict = base64.b64encode(b"[1, 2]").decode("ascii")
    res_list = handle_budget_alert(_FakeCloudEvent({"message": {"data": non_dict}}))
    _expect(res_list == "empty", "non-object json must return empty")

    dry_payload = base64.b64encode(b'{"dryRun": true, "costAmount": 10}').decode("ascii")
    prev = os.environ.pop("TARGET_PROJECT_ID", None)
    try:
        try:
            handle_budget_alert(_FakeCloudEvent({"message": {"data": dry_payload}}))
        except MissingProjectIdError:
            pass
        else:
            _expect(condition=False, message="missing TARGET_PROJECT_ID must fail")
        os.environ["TARGET_PROJECT_ID"] = "ra8-ci-example"
        result = handle_budget_alert(_FakeCloudEvent({"message": {"data": dry_payload}}))
        _expect(result == "dry_run", f"expected dry_run, got {result}")
    finally:
        if prev is None:
            os.environ.pop("TARGET_PROJECT_ID", None)
        else:
            os.environ["TARGET_PROJECT_ID"] = prev


def _run_selftest() -> int:
    """Run offline kill-switch validation."""
    _test_amounts_and_payloads()
    _test_cloud_events()
    print("killswitch main selftest: PASS")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        raise SystemExit(_run_selftest())
    print("usage: main.py --selftest", file=sys.stderr)
    raise SystemExit(2)
