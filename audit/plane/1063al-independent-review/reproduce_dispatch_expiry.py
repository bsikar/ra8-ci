"""Inert Linux/root reproduction of expiry during the final lineage comparison."""

import json
import sys
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

AUTHORITY_EXPIRES = 1050
CANDIDATE = Path(__file__).resolve().parents[1] / "1063ak-storage-correction"
sys.path.insert(0, str(CANDIDATE))
import test_correction as fixture  # noqa: E402 -- import pinned sibling candidate
import transaction_v3 as runtime  # noqa: E402 -- import pinned sibling candidate
from plan_v3 import HOST_UID  # noqa: E402 -- import pinned sibling candidate
from trusted_fs import Directory  # noqa: E402 -- import pinned sibling candidate


def reproduce(kind: str) -> dict:
    """Delay the final lineage comparison before a real fixture descriptor mutation."""
    test = fixture.LinuxRuntime("test_complete_flow_independent_receive_and_predecessor")
    test.setUp()
    real = runtime.NasAdapter()
    target = test.root / "owned-fixture"
    target.mkdir(mode=0o755)
    original_execute = test.fake.execute
    original_lineage = runtime.lineage
    calls = [0]
    observation = []

    def pin(_observed: dict) -> None:
        real.target = Directory(target)

    def execute(operation: dict, guard: Callable[[], None]) -> tuple[int, bytes, bytes]:
        if operation["kind"] == "command":
            return original_execute(operation, guard)
        test.fake.calls.append(operation)
        rc, out, err = real.execute(operation, guard)
        if operation["kind"] == "fchown":
            test.fake.value["path"].update(uid=HOST_UID, gid=HOST_UID)
        else:
            test.fake.value["path"]["mode"] = 0o700
        st = target.stat()
        observation.append(
            {
                "kind": operation["kind"],
                "clock_at_return": test.clock[0],
                "uid": st.st_uid,
                "mode": st.st_mode & 0o777,
            }
        )
        return rc, out, err

    def lineage(a: dict, b: dict) -> None:
        original_lineage(a, b)
        calls[0] += 1
        if calls[0] == (3 if kind == "fchown" else 6):
            test.clock[0] = 1050  # authority expires at 1050

    test.fake.pin = pin
    test.fake.execute = execute
    error = None
    try:
        with test.context() as ctx, patch.object(runtime, "lineage", lineage):
            try:
                runtime.apply(ctx)
            except ValueError as exc:
                error = str(exc)
        matching = [r for r in observation if r["kind"] == kind]
        return {
            "kind": kind,
            "reproduced": bool(matching and matching[-1]["clock_at_return"] >= AUTHORITY_EXPIRES),
            "observation": observation,
            "apply_error": error,
            "lineage_calls": calls[0],
            "live_commands": False,
        }
    finally:
        real.close()
        test.tearDown()


if __name__ == "__main__":
    with patch("metadata_v3.query", side_effect=AssertionError("NAS disabled")):
        rows = [reproduce(kind) for kind in ("fchown", "fchmod")]
    print(json.dumps(rows, sort_keys=True))
    if not all(r["reproduced"] for r in rows):
        message = "not reproduced"
        raise SystemExit(message)
