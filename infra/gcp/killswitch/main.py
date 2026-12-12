# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Cloud Run function (Gen 2) billing kill-switch for the GCP burst project.

Triggered by Pub/Sub messages from a Cloud Billing budget configured with
``INCLUDE_ALL_CREDITS`` (net out-of-pocket spend). When ``costAmount > 0`` (i.e.
promotional/subscription credits have been exhausted and real spend began),
all Compute Engine instances across all zones in the target project are
deleted and the billing account is unlinked from the project to hard-stop
any further charges.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Protocol

import functions_framework
from googleapiclient import discovery
from googleapiclient.errors import HttpError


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


def delete_all_compute_instances(
    compute: _ComputeClientProto, project_id: str
) -> list[str]:
    """Delete all Compute Engine instances across all zones in ``project_id``."""
    deleted: list[str] = []
    request: _RequestProto | None = compute.instances().aggregatedList(
        project=project_id
    )
    while request is not None:
        response = request.execute()
        raw_items = response.get("items")
        items = raw_items if isinstance(raw_items, dict) else {}
        for zone_path, scoped in items.items():
            if not isinstance(scoped, dict):
                continue
            instances = scoped.get("instances")
            if not isinstance(instances, list) or not instances:
                continue
            zone = str(zone_path).rsplit("/", 1)[-1]
            for inst in instances:
                if not isinstance(inst, dict) or "name" not in inst:
                    continue
                name = str(inst["name"])
                try:
                    compute.instances().delete(
                        project=project_id, zone=zone, instance=name
                    ).execute()
                    deleted.append(f"{zone}/{name}")
                except HttpError as err:
                    print(f"ERROR deleting {zone}/{name}: {err}")
        request = compute.instances().aggregatedList_next(
            previous_request=request, previous_response=response
        )
    return deleted


def disable_project_billing(
    billing: _BillingClientProto, project_id: str
) -> dict[str, object]:
    """Unlink the billing account from ``project_id`` to hard-stop spend."""
    project_name = f"projects/{project_id}"
    return (
        billing.projects()
        .updateBillingInfo(name=project_name, body={"billingAccountName": ""})
        .execute()
    )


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

    raw_cost = payload.get("costAmount", 0)
    raw_budget = payload.get("budgetAmount", 0)
    cost_amount = float(raw_cost) if isinstance(raw_cost, int | float | str) else 0.0
    budget_amount = (
        float(raw_budget) if isinstance(raw_budget, int | float | str) else 0.0
    )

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

    compute: _ComputeClientProto = (
        compute_client
        if compute_client is not None
        else discovery.build("compute", "v1", cache_discovery=False)
    )
    deleted = delete_all_compute_instances(compute, project_id)
    print(f"Deleted Compute Engine instances: {deleted}")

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
    raw_msg = cloud_event.data.get("message")
    if not isinstance(raw_msg, dict):
        print("Received malformed Pub/Sub message; ignoring.")
        return "empty"
    encoded = raw_msg.get("data")
    if not isinstance(encoded, str) or not encoded:
        print("Received empty Pub/Sub message; ignoring.")
        return "empty"

    payload_str = base64.b64decode(encoded).decode("utf-8")
    payload = json.loads(payload_str)
    if not isinstance(payload, dict):
        print("Received non-object budget payload; ignoring.")
        return "empty"
    print(f"Budget alert payload: {json.dumps(payload)}")

    project_id = os.environ.get("TARGET_PROJECT_ID", "").strip()
    if not project_id:
        raise MissingProjectIdError

    return process_budget_payload(payload, project_id)
