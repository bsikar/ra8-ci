# Bounded snapshot-catalog continuity proposal

UNAPPLIED pure qualification library. Independent review is required.

AY observed unchanged target dataset, unchanged exports, and a dataset-map delta
of one addition, one removal and one snapshots_changed property. AZ qualified
only a single unrelated snapshot replacement pair (`PAIR_COUNT = 1`). During the
subsequent BH independent pre-operation qualification, the target and non-dataset
structural checks passed, but normal ongoing NAS snapshot activity exceeded AZ's
single-pair assumption (`one snapshot replacement only`). AW/AX remain UNKNOWN.

This proposal preserves the original AP runtime, protected received bundle, AZ/BA
and BG/BH artifacts, and normal AV evidence unchanged. It never rewrites the
original receipt or reruns operations. It first validates that complete historical
receipt against its own recorded observation and clocks. It separately validates
current desired target state, host, exposure, fresh clocks and 15 TiB available
floor.

All non-dataset structural fields must match exactly, including exports, mount
records, descriptor ancestry, host/schema/binaries and account/health flags. The
entire backup target property map must match. Non-snapshot ZFS object membership
(`filesystem`, `volume`, or any other non-snapshot type) must match exactly.

Differences elsewhere qualify only if bounded (`MAX_SNAPSHOT_CHANGES = 256`)
additions, removals or GUID replacements occur among actual snapshot objects
outside the backup target and its descendants, under existing stable unrelated
filesystem or volume parents. Every retained unreplaced snapshot must match
its entire property map. Every mutated snapshot parent must be an existing
unrelated filesystem or volume whose only property change is a strictly
increasing decimal `snapshots_changed` value with unchanged source/metadata.
Every parent with a snapshot catalog mutation must exhibit a strictly advancing
`snapshots_changed` clock, and at most `MAX_SNAPSHOT_CHANGES` parent clocks may
advance. Target and descendant snapshots, filesystem/volume additions or removals,
source or unknown property changes, and unrelated mount/export changes refuse.

The library returns only classification (`UNCHANGED` or
`UNRELATED_SNAPSHOT_CATALOG_CHANGED`), bounded snapshot/parent delta counts and
hashes with `operation_authority=false`. It does not assert a scheduler/owner/cause,
snapshot contents, recovery or service readiness.

Author tests include nine portable adversarial model tests and one Linux/root
composition test that generates an actual accepted AP/AS private journal/handoff,
confirms original AP rejects the synthetic external delta, and checks this bounded
catalog policy plus target-GUID refusal. Windows explicitly skips that Linux test.
Run Python `-I -B` and `-I -B -O`; Linux uses private mount/network namespaces.
Fixtures never contact NAS/PVE. Actual host compatibility and BG NFS probe
observation remain a separate read-only review observation; NFS export WITHHELD,
topology DESIGN_ONLY.
