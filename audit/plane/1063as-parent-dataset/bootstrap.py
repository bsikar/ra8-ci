"""Verify the reviewed parent source before invoking a single typed packet."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys

MAX_INPUT = 5 * 1024 * 1024
PUBLIC = "ra8ci-1063as-response-v1"
ARGUMENT_COUNT = 2


def require(ok: bool, message: str) -> None:
    """Raise a classified protocol error without embedding private input values."""
    if not ok:
        raise ValueError(message)


def process(raw: bytes, expected_source: str) -> tuple[int, dict]:
    """Reject bad source before execution and classify every failed call UNKNOWN."""
    try:
        require(
            sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "isolated bytecode-free bootstrap required",
        )
        require(
            len(raw) <= MAX_INPUT and re.fullmatch(r"[0-9a-f]{64}", expected_source) is not None,
            "bootstrap input bounds",
        )
        envelope = json.loads(raw)
        require(set(envelope) == {"source", "packet"}, "bootstrap envelope")
        source = base64.b64decode(envelope["source"], validate=True)
        require(
            hashlib.sha256(source).hexdigest() == expected_source, "reviewed parent source mismatch"
        )
        scope = {"__name__": "verified_parent", "__file__": "<verified-parent>"}
        exec(compile(source, "<verified-parent>", "exec"), scope)  # noqa: S102 -- caller pins exact independently reviewed source hash
        result = scope["run"](envelope["packet"], source)
    except Exception as error:  # noqa: BLE001 -- typed boundary never emits private exception text
        return 2, {
            "contract": PUBLIC,
            "status": "UNKNOWN_NO_RETRY",
            "error_class": type(error).__name__,
        }
    return 0, result


def main() -> int:
    """Provide a bounded stdin interface for isolated fixtures and reviewed transport."""
    expected = sys.argv[1] if len(sys.argv) == ARGUMENT_COUNT else ""
    code, result = process(sys.stdin.buffer.read(MAX_INPUT + 1), expected)
    print(json.dumps(result, sort_keys=True), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
