# Author snapshot-catalog continuity verification

Author inert suite PASS: ten Linux/root tests in normal and optimized isolated
Python. Windows passes nine portable tests and explicitly skips one Linux/root
composition test in both modes. Exact source/command/output hashes are retained.
Ruff passes. This proposal leaves AP, AS, AZ/BA, BG/BH and the original receipt
unchanged.

It replaces AZ's single-pair limit with bounded (`MAX_SNAPSHOT_CHANGES = 256`)
snapshot-catalog validation outside the backup target and its descendants,
requiring exact non-snapshot ZFS object membership, unchanged retained snapshot
properties unless GUID replaced, existing stable unrelated filesystem/volume
parents, and strictly advancing decimal `snapshots_changed` parent clocks.

Independent policy review and actual read-only qualification with BG NFS probe
observation are PENDING. This library creates no live operation authority.
Export WITHHELD; topology DESIGN_ONLY. See README.md.
