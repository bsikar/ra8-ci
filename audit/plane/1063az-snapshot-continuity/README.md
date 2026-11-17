# Bounded snapshot continuity proposal

UNAPPLIED pure qualification library. Independent review is required.

AY observed unchanged target dataset, unchanged exports, and a dataset-map delta
of one addition, one removal and one snapshots_changed property. AY did not
identify the added/removed types or establish a cause. AW/AX remain UNKNOWN.

This proposal preserves the original AP runtime, protected received bundle and
normal AV evidence. It never rewrites the original receipt or reruns operations.
It first validates that complete historical receipt against its own recorded
observation and clocks. It separately validates current desired target state,
host, exposure, fresh clocks and 15 TiB available floor.

All non-dataset structural fields must match exactly, including exports, mount
records, descriptor ancestry, host/schema/binaries and account/health flags. The
entire backup target property map must match. Differences elsewhere qualify only
if exactly one old snapshot is absent and one new snapshot is present, with
distinct GUIDs under the same existing unrelated filesystem/volume parent. Both
objects must have actual snapshot type and exact canonical identity. The parent's
only permitted property change is a strictly increasing numeric snapshots_changed
value with unchanged source/metadata. Every other existing property/map stays
equal. Target and descendant snapshots, filesystem additions/removals, source or
unknown property changes, extra objects and unrelated mount/export changes refuse.

The library returns only classification and hashes with operation_authority=false.
It does not assert a scheduler/owner/cause, snapshot contents, recovery or service
readiness. A later export continuation must independently qualify a new fresh
observation and retain that current baseline privately, then preserve its exact
stable definitions during a separately reviewed one-shot export. This public
classification is never live apply authority or a replacement original receipt.

Author tests include eight portable adversarial model tests and one Linux/root
composition test that generates an actual accepted AP/AS private journal/handoff,
confirms original AP rejects the synthetic external delta, and checks this narrow
policy plus target-GUID refusal. Windows explicitly skips that Linux test. Run
Python -I -B and -I -B -O; Linux uses private mount/network namespaces. Fixtures
never contact NAS/PVE. Actual host compatibility remains a separate read-only
review observation; NFS export WITHHELD, topology DESIGN_ONLY.
