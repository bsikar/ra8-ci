#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Standalone offline selftest suite for ``infra/gcp/reap_orphans.py``."""

from __future__ import annotations

import importlib
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _expect(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


class _ErrorComputeClient:
    """Fake client that fails on delete to verify error reporting."""

    def __init__(self, reaper_error: type[Exception]) -> None:
        self._error = reaper_error

    def list_aggregated(self, project_id: str, kind: str) -> list[tuple[str, dict[str, Any]]]:
        _ = project_id
        if kind == "instance":
            return [
                (
                    "us-central1-a",
                    {
                        "id": "999",
                        "name": "ra8-gcp-stuck",
                        "labels": {"managed-by": "ra8-ci"},
                        "creationTimestamp": "2026-12-09T10:00:00.000-07:00",
                    },
                )
            ]
        return []

    def delete_resource(self, project_id: str, candidate: object) -> None:
        _ = (project_id, candidate)
        msg = "simulated delete failure"
        raise self._error(msg)


def main() -> int:
    """Run core reaper selftest plus CLI, timezone, and error-path assertions."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    reaper = importlib.import_module("reap_orphans")

    _expect(reaper.run_selftest() == 0, "reap_orphans.run_selftest() failed")

    parser = reaper.build_parser()
    defaults = parser.parse_args([])
    _expect(
        defaults.project == "ra8-ci-burst-example",
        f"unexpected default project: {defaults.project}",
    )
    _expect(
        defaults.max_age_minutes == reaper.DEFAULT_MAX_AGE_MINUTES,
        "expected max_age_minutes default 90",
    )
    _expect(defaults.apply is False, "expected dry-run by default")

    parsed_tz = reaper.parse_timestamp("2026-12-09T10:00:00.000-07:00")
    _expect(
        parsed_tz == datetime(2026, 12, 9, 17, 0, 0, tzinfo=UTC),
        f"unexpected tz conversion: {parsed_tz}",
    )

    err_client = _ErrorComputeClient(reaper.ReaperError)
    candidates, errors = reaper.scan_and_reap(
        err_client,
        project_id="ra8-ci-burst-example",
        policy=reaper.ReapPolicy(),
        apply=True,
        now=datetime(2026, 12, 9, 19, 0, 0, tzinfo=UTC),
    )
    _expect(len(candidates) == 1, "expected 1 scanned candidate")
    _expect(len(errors) == 1 and "simulated delete failure" in errors[0], "expected delete error")

    print("reap_orphans_selftest.py: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
