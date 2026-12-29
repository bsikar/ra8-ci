#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Standalone selftest for ``infra/gcp/killswitch/main.py``."""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path


def _noop_build(*_args: object, **_kwargs: object) -> None:
    return None


def _install_google_stubs() -> None:
    if "functions_framework" not in sys.modules:
        ff = types.ModuleType("functions_framework")
        ff.cloud_event = lambda fn: fn  # type: ignore[attr-defined]
        sys.modules["functions_framework"] = ff

    if "googleapiclient" not in sys.modules:
        ga = types.ModuleType("googleapiclient")
        disc = types.ModuleType("googleapiclient.discovery")
        errs = types.ModuleType("googleapiclient.errors")

        class HttpError(Exception):
            pass

        disc.build = _noop_build  # type: ignore[attr-defined]
        errs.HttpError = HttpError  # type: ignore[attr-defined]
        ga.discovery = disc  # type: ignore[attr-defined]
        ga.errors = errs  # type: ignore[attr-defined]
        sys.modules["googleapiclient"] = ga
        sys.modules["googleapiclient.discovery"] = disc
        sys.modules["googleapiclient.errors"] = errs


class _Exec:
    def __init__(self, result: dict[str, object], page_idx: int = 0) -> None:
        self._result = result
        self.page_idx = page_idx

    def execute(self) -> dict[str, object]:
        return self._result


class _PaginatedApi:
    def __init__(self, pages: list[dict[str, object]]) -> None:
        self._pages = pages

    def aggregatedList(self, *, project: str) -> _Exec:  # noqa: N802
        _ = project
        return _Exec(self._pages[0], page_idx=0)

    def aggregatedList_next(  # noqa: N802
        self,
        *,
        previous_request: _Exec,
        previous_response: dict[str, object],
    ) -> _Exec | None:
        _ = previous_response
        next_idx = previous_request.page_idx + 1
        if next_idx < len(self._pages):
            return _Exec(self._pages[next_idx], page_idx=next_idx)
        return None


class _FakeInstances(_PaginatedApi):
    def __init__(self) -> None:
        super().__init__(
            [
                {
                    "items": {
                        "zones/us-central1-a": {
                            "instances": [{"name": "runner-1"}, {"name": "runner-2"}]
                        },
                        "zones/us-central1-b": {"instances": []},
                    },
                    "nextPageToken": "page-2",
                },
                {"items": {"zones/us-central1-c": {"instances": [{"name": "runner-3"}]}}},
            ]
        )
        self.deleted: list[tuple[str, str, str]] = []

    def delete(self, *, project: str, zone: str, instance: str) -> _Exec:
        self.deleted.append((project, zone, instance))
        return _Exec({"status": "DONE"})


class _FakeDisks(_PaginatedApi):
    def __init__(self) -> None:
        super().__init__(
            [
                {
                    "items": {
                        "zones/us-central1-a": {
                            "disks": [
                                {"name": "in-use-disk", "users": ["vm-1"]},
                                {"name": "orphan-disk"},
                            ]
                        }
                    }
                }
            ]
        )
        self.deleted: list[tuple[str, str, str]] = []

    def delete(self, *, project: str, zone: str, disk: str) -> _Exec:
        self.deleted.append((project, zone, disk))
        return _Exec({"status": "DONE"})


class _FakeAddresses(_PaginatedApi):
    def __init__(self) -> None:
        super().__init__(
            [
                {
                    "items": {
                        "regions/us-central1": {
                            "addresses": [
                                {"name": "in-use-ip", "status": "IN_USE", "users": ["vm-1"]},
                                {"name": "orphan-ip", "status": "RESERVED"},
                            ]
                        }
                    }
                }
            ]
        )
        self.deleted: list[tuple[str, str, str]] = []

    def delete(self, *, project: str, region: str, address: str) -> _Exec:
        self.deleted.append((project, region, address))
        return _Exec({"status": "DONE"})


class _FakeCompute:
    def __init__(self) -> None:
        self.instances_api = _FakeInstances()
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

    def updateBillingInfo(  # noqa: N802
        self, *, name: str, body: dict[str, object]
    ) -> _Exec:
        self.calls.append((name, body))
        return _Exec({"billingAccountName": "", "billingEnabled": False})


class _FakeBilling:
    def __init__(self) -> None:
        self.projects_api = _FakeBillingProjects()

    def projects(self) -> _FakeBillingProjects:
        return self.projects_api


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def main() -> int:
    """Exercise dryRun, active credits, and net-spend kill-switch paths."""
    _install_google_stubs()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    ks = importlib.import_module("main")

    compute = _FakeCompute()
    billing = _FakeBilling()

    res_dry = ks.process_budget_payload(
        {"dryRun": True, "costAmount": 99.0, "budgetAmount": 1.0},
        "ra8-ci-burst-example",
        compute_client=compute,
        billing_client=billing,
    )
    _expect(res_dry == "dry_run", f"unexpected dryRun result: {res_dry}")
    _expect(compute.instances_api.deleted == [], "dryRun should not delete VMs")
    _expect(compute.disks_api.deleted == [], "dryRun should not delete disks")
    _expect(compute.addresses_api.deleted == [], "dryRun should not delete IPs")
    _expect(billing.projects_api.calls == [], "dryRun should not disable billing")

    res_ok = ks.process_budget_payload(
        {"costAmount": 0.0, "budgetAmount": 1.0},
        "ra8-ci-burst-example",
        compute_client=compute,
        billing_client=billing,
    )
    _expect(res_ok == "credits_active", f"unexpected credits_active result: {res_ok}")
    _expect(compute.instances_api.deleted == [], "0 cost should not delete VMs")
    _expect(billing.projects_api.calls == [], "0 cost should not disable billing")

    res_kill = ks.process_budget_payload(
        {"costAmount": 0.02, "budgetAmount": 1.0},
        "ra8-ci-burst-example",
        compute_client=compute,
        billing_client=billing,
    )
    _expect(res_kill == "killed", f"unexpected killed result: {res_kill}")
    _expect(
        compute.instances_api.deleted
        == [
            ("ra8-ci-burst-example", "us-central1-a", "runner-1"),
            ("ra8-ci-burst-example", "us-central1-a", "runner-2"),
            ("ra8-ci-burst-example", "us-central1-c", "runner-3"),
        ],
        f"unexpected deleted instances: {compute.instances_api.deleted}",
    )
    _expect(
        compute.disks_api.deleted == [("ra8-ci-burst-example", "us-central1-a", "orphan-disk")],
        f"unexpected deleted disks: {compute.disks_api.deleted}",
    )
    _expect(
        compute.addresses_api.deleted == [("ra8-ci-burst-example", "us-central1", "orphan-ip")],
        f"unexpected deleted addresses: {compute.addresses_api.deleted}",
    )
    _expect(
        billing.projects_api.calls
        == [("projects/ra8-ci-burst-example", {"billingAccountName": ""})],
        f"unexpected billing calls: {billing.projects_api.calls}",
    )

    class _FailingInstances:
        def aggregatedList(self, *, project: str) -> _Exec:  # noqa: N802
            _ = project
            msg = "simulated compute 503"
            raise RuntimeError(msg)

    class _FailingCompute:
        def instances(self) -> _FailingInstances:
            return _FailingInstances()

    billing_after_fail = _FakeBilling()
    res_kill_fail = ks.process_budget_payload(
        {"costAmount": 0.50, "budgetAmount": 1.0},
        "ra8-ci-burst-example",
        compute_client=_FailingCompute(),
        billing_client=billing_after_fail,
    )
    _expect(res_kill_fail == "killed", f"unexpected result on compute error: {res_kill_fail}")
    _expect(
        billing_after_fail.projects_api.calls
        == [("projects/ra8-ci-burst-example", {"billingAccountName": ""})],
        f"billing unlink failed after compute error: {billing_after_fail.projects_api.calls}",
    )

    print("killswitch selftest: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
