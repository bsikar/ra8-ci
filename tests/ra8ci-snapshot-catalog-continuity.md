# Independent snapshot-catalog continuity and installed NFS probe review

## Prerequisites

Read exact sealed `1063bi-snapshot-catalog-continuity` candidate, its `dependency-lock.json`,
and accepted `1063bg-nfs-event-proof` (`1f1fbe215cbb3234ff218be6915602b9eae4f4f9c34b131de249cf0da49e7cfa`)
plus `1063bh-independent-nfs-event-proof`. Verify manifest, exact membership/source lock and
all dependency bytes before and after review. No candidate/predecessor changes. No further
subagents/Git/PR/YouTrack actions. Report only in a NEW
`audit/plane/1063bj-independent-catalog-and-nfs-probe` directory. Temporary helper source
stays in OS temp and is retained readably in report JSON; no `.py` report helpers.

## Mandatory checks

1. Inspect `1063bi` policy and source. Verify it validates original history (`AP_SEAL`)
   rather than reconstructing a failed result, and validates current desired/host/exposure/
   freshness/capacity independently. Confirm non-snapshot ZFS membership (`filesystem`,
   `volume`, etc.) is locked, target and descendant snapshots are excluded, retained
   unreplaced snapshots match exactly, mutated parents are existing stable unrelated
   filesystems/volumes with only strictly advancing decimal `snapshots_changed` values and
   unchanged source/metadata, every catalog mutation requires a parent clock advance, and
   `MAX_SNAPSHOT_CHANGES = 256` bounds both snapshot delta and clock parents.
2. Run `test_bridge.py` on Windows normal/optimized and Linux/root normal/optimized using
   `-I -B` (`-O`) and Linux `unshare` private network/mount namespaces. Expect ten tests:
   nine portable passes/one explicit skip on Windows; all ten pass on Linux/root.
3. Add independent inert controls beyond author assertions (e.g. final freshness refusal,
   private projection/input immutability, parent clock metadata addition refusal, clock-only
   parent advance vs snapshot mutation, and exact AZ refusal on a multi-snapshot catalog
   delta that BI qualifies).
4. Only after the full source/inert gate passes, run one bounded read-only SSH compatibility
   observation to `truenas` (`BatchMode=yes`, `StrictHostKeyChecking=yes`, bounded timeouts,
   `sudo -n /usr/bin/python3 -I -B -`). Pin exact `AP`, `BI` and `BG` manifests/locks in
   memory, verify protected original handoff, normal receive receipt, boot ID and host
   binding, collect one fresh AP snapshot, qualify with exact `BI.qualify`, and invoke exact
   `BG.observe` with fresh/identity guard. Verify `ActiveEnterTimestamp` UTC parsing and
   child-only `TZ=UTC`. No NAS writes, staging, `Context`, mutator, export, reload, service
   action, credential access, cleanup or retry. Keep private metadata in remote process
   memory; report only typed public predicates and hashes/counts.
5. Separate pure-library acceptance from actual pre-operation compatibility. Export/reload
   execution, client continuity, PVE share access, backup/restore and CI readiness remain
   unproved; no operation authority. Recheck all candidate/dependency hashes and seal report
   with `SHA256SUMS.json` and `MANIFEST.sha256`.
