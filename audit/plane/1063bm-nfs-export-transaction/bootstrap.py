"""Verify reviewed parent and export-journal sources before invoking one packet."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
import types

MAX_INPUT = 5 * 1024 * 1024
PUBLIC = "ra8ci-1063bm-response-v1"
ARGUMENT_COUNT = 3


def require(ok: bool, message: str) -> None:
    """Raise a classified protocol error without embedding private input values."""
    if not ok:
        raise ValueError(message)


def verified_module(encoded: object, expected: str, name: str) -> tuple[bytes, types.ModuleType]:
    """Decode and hash-verify one reviewed module before compiling or executing it."""
    require(type(encoded) is str and re.fullmatch(r"[0-9a-f]{64}", expected) is not None, name)
    source = base64.b64decode(encoded, validate=True)
    require(hashlib.sha256(source).hexdigest() == expected, name + " source mismatch")
    module = types.ModuleType(name)
    module.__file__ = f"<{name}>"
    sys.modules[name] = module
    exec(compile(source, module.__file__, "exec"), module.__dict__)  # noqa: S102 -- caller pins exact independently reviewed source hash
    return source, module


def process(raw: bytes, expected_parent: str, expected_journal: str) -> tuple[int, dict]:
    """Reject bad sources before execution and classify every failed call UNKNOWN."""
    try:
        require(
            sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "isolated bytecode-free bootstrap required",
        )
        require(len(raw) <= MAX_INPUT, "bootstrap input bounds")
        envelope = json.loads(raw)
        require(
            type(envelope) is dict
            and set(envelope) == {"parent_source", "journal_source", "packet"},
            "bootstrap envelope",
        )
        journal_bytes, _ = verified_module(
            envelope["journal_source"], expected_journal, "export_journal"
        )
        parent_bytes, parent_mod = verified_module(
            envelope["parent_source"], expected_parent, "verified_parent"
        )
        result = parent_mod.run(envelope["packet"], parent_bytes, journal_bytes)
    except Exception as error:  # noqa: BLE001 -- typed boundary never emits private exception text
        return 2, {
            "contract": PUBLIC,
            "status": "UNKNOWN_NO_RETRY",
            "error_class": type(error).__name__,
        }
    return 0, result


def main() -> int:
    """Provide a bounded stdin interface for isolated fixtures and reviewed transport."""
    expected_parent = sys.argv[1] if len(sys.argv) == ARGUMENT_COUNT else ""
    expected_journal = sys.argv[2] if len(sys.argv) == ARGUMENT_COUNT else ""
    code, result = process(sys.stdin.buffer.read(MAX_INPUT + 1), expected_parent, expected_journal)
    print(json.dumps(result, sort_keys=True), flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
