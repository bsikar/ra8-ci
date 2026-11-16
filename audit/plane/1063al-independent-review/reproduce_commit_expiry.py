"""Inert Linux/root reproduction: receipt creation can cross authority expiry."""

import json
import sys
from pathlib import Path
from unittest.mock import patch

AUTHORITY_EXPIRES = 1050
CANDIDATE = Path(__file__).resolve().parents[1] / "1063ak-storage-correction"
sys.path.insert(0, str(CANDIDATE))
import test_correction as fixture  # noqa: E402 -- import pinned sibling candidate
from transaction_v3 import receive  # noqa: E402 -- import pinned sibling candidate
from trusted_fs import Directory  # noqa: E402 -- import pinned sibling candidate


def reproduce() -> dict:
    """Delay receipt ancestry validation past the separately approved deadline."""
    test = fixture.LinuxRuntime("test_complete_flow_independent_receive_and_predecessor")
    test.setUp()
    try:
        test.applied()
        original_create, original_validate = Directory.create, Directory.validate
        observed = []

        def create(directory: Directory, name: str, raw: bytes) -> None:
            if name != "complete.json":
                original_create(directory, name, raw)
                return

            def delayed_validate(target: Directory) -> None:
                original_validate(target)
                test.clock[0] = 1061  # receive authority expires at 1050

            with patch.object(Directory, "validate", delayed_validate):
                original_create(directory, name, raw)
            observed.append(
                {
                    "actual_clock_after_create": test.clock[0],
                    "receipt_file_exists": (directory.path / name).exists(),
                }
            )

        with test.context() as ctx, patch.object(Directory, "create", create):
            result = receive(ctx)
        return {
            "reproduced": result["receipt"]["status"] == "PARENT_RECEIVED"
            and test.clock[0] >= AUTHORITY_EXPIRES,
            "receive_returned_success": True,
            "actual_clock": test.clock[0],
            "authority_expires": 1050,
            "receipt_recorded_ended": result["receipt"]["ended"],
            "observed": observed,
            "status": result["receipt"]["status"],
            "live_commands": False,
        }
    finally:
        test.tearDown()


if __name__ == "__main__":
    with patch("metadata_v3.query", side_effect=AssertionError("NAS disabled")):
        result = reproduce()
    print(json.dumps(result, sort_keys=True))
    if not result["reproduced"]:
        message = "not reproduced"
        raise SystemExit(message)
