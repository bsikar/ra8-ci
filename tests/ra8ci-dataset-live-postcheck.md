# RA8CI-105 independent read-only dataset postcheck

## Prerequisites

The parent has completed separately authorized dataset-only stage/preflight/apply/
receive. Read 1063av-parent-dataset-execution scope and all four validated normal
responses before any host contact. Verify its manifest and exact membership.
1063as and AP/AR/AT seals remain those recorded there. No further subagents.
Output only to a NEW audit/plane/1063aw-independent-live-postcheck directory.

One bounded read-only SSH invocation to alias truenas is allowed. Use BatchMode,
StrictHostKeyChecking=yes, finite connection/server-alive limits and subprocess
timeout; remote `sudo -n /usr/bin/python3 -I -B -`. Credentials already work;
do not read or print credentials. No staging, file writes, Context, mutator,
apply/receive rerun, service action, cleanup, recovery or retry on the NAS.
Full private metadata and the handoff must remain in remote process memory.
Persist only parsed public hashes/counts, exact collector source and typed result.
Discard raw SSH stdout/stderr. A failed observation remains UNKNOWN, no retry.

## Suite: received dataset continuity

1. Verify all exact candidate/dependency/report seals and normal public responses.
   Author a minimal in-memory read-only collector, pin AP files before module
   import. Use the accepted seven-module dependency order from the parent wrapper.
   Set a clean fixed subprocess environment and disable bytecode. Never invoke
   Context or actual adapter methods. Read the private runtime handoff only via
   accepted trusted_fs.Directory protections at the exact namespace in AV scope.
2. Require its bytes to hash to the validated normal receive handoff SHA. This
   verifies a previously received result; never reconstruct a missing normal
   return from private status files. Require receipt GUID/hash to match AV.
3. Collect one fresh metadata_v3.snapshot. Validate host hash and fresh clocks.
   Invoke authority_v3.predecessor(bundle,current,APseal), which checks complete
   retained journal/receipt/decision lineage and structural current continuity.
   Also verify desired dataset properties/ownership/mode/mount, capacity floor,
   no target export and unchanged stable existing export definitions. Output only
   boolean verdicts, GUID, hashes, capacity and counts, never private definitions.
4. Recheck local evidence and dependency bytes unchanged. Seal your result with
   SHA256SUMS.json/MANIFEST.sha256. Report PASS only on a normal read-only result
   with every expected check satisfied; otherwise UNKNOWN or a precise failure.

Expected scope: bounded live dataset postcheck only. NFS export remains WITHHELD,
topology DESIGN_ONLY; no backup/SQL restore, retention, performance, shared-client
continuity or CI service readiness is inferred. No Git, PR or YouTrack writes.
