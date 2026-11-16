"""NEW namespace tombstone. Original namespace bytes are untouched. No import I/O."""

from __future__ import annotations


def apply_phase(*_args: object, **_kwargs: object) -> None:
    """Refuse legacy apply before touching any journal."""
    message = "Legacy apply disabled before journal access. NAS v3 only after independent review."
    raise ValueError(message)


def receive(*_args: object, **_kwargs: object) -> dict:
    """Consume separate authority once and prove fresh dataset continuity."""
    message = "Legacy receive disabled before journal access. NAS v3 only after independent review."
    raise ValueError(message)


if __name__ == "__main__":
    message = "Legacy apply AND receive disabled. No journal access."
    raise SystemExit(message)
