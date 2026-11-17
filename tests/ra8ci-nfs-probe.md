# Independent installed NFS probe review

## Prerequisites

Review sealed 1063bc-export-continuation read-only library and all dependency-lock
bytes. No candidate/predecessor edits. Report only to a NEW
audit/plane/1063bd-independent-nfs-probe directory. Helper sources go to OS temp,
then readable report JSON; no .py report helpers. No subagents/Git/PR/YouTrack writes.

One bounded read-only SSH to truenas is authorized after source review and inert
controls have no blockers. Strict host keys, BatchMode, finite connect/alive limits,
timeout120s and sudo -n Python -I -B. No staging/writes, Context, mutator, export,
service action, NFS reload, credential access, recovery, cleanup or retry. NSS public
user/group numeric lookups and the library's fixed metadata queries are allowed.
Full NAS metadata/client/backing/table values remain remote memory; discard streams.

## Suite

1. Verify manifest/seal, exact membership/source lock and dependency bytes. Inspect
   all probe source and README. Check fixed read-only calls, source/unit/binary
   binding, root file read protection, client renewal exclusion and exports.d
   side-effect prevention. Check current existing definition/table/NSS validation.
2. Execute test_probe.py Windows normal/-O and Linux/root normal/-O with -I -B;
   Linux unshare private network/mount. Eighteen discovered: seventeen pass/one
   explicit skip Windows; all eighteen pass Linux. Record exact commands/results.
3. Add at least two independent inert negative controls at meaningful boundaries
   (e.g. action result mismatch, client/table/backing field binding, stale return,
   failed unit while still active, unsafe file substitution or conflicting options).
   Challenge postconditions independently rather than only rerunning author cases.
4. If source/control review is ACCEPT, author a minimal pinned in-memory collector
   using exact AP/AS/AZ and probe bytes. Verify original AV received handoff, boot/
   host and normal hashes; keep full handoff private. Collect one fresh AP snapshot,
   qualify its dataset with accepted AZ, and invoke exact probe.observe with a
   guard checking fresh metadata/identity. No test invokes actual post-reload
   operations; installed pre-operation compatibility is a separate verdict.
5. Validate typed result and output only boolean checks, parsed nonprivate unit
   health, source/binary/unit/config/client/worker/backing/table hashes and counts,
   capacity/clock and original handoff/receipt scope hashes. Unknown includes only
   fixed checkpoint, class and a whitelisted literal message from public source.
   No private paths/users/addresses/records may enter report or exceptions. No retry.
6. Recheck candidate/dependency bytes and seal JSON/Markdown/log report. Separate
   pure-policy fixture verdict from actual pre-operation compatibility observation.
   Export/reload execution, post-reload client continuity, PVE share access, backup
   protocol/restore and CI readiness remain unproved; no operation authority.
