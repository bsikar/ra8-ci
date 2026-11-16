"""NEW namespace v2 tombstone. Never imports the old active CLI."""

from __future__ import annotations

if __name__ == "__main__":
    message = "NAS v2 apply AND receive disabled. No journal access."
    raise SystemExit(message)
