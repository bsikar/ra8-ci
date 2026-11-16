# RA8CI-105 corrected storage runtime independent verification

## Prerequisites

- Candidate: `audit/plane/1063am-storage-correction`, whole manifest SHA-256
  `20b06e80a9bf9c18ef82d44e3107c06f79f90ec086bb32b282c9fc7a8f287a88`.
- Previous independent findings are in
  `audit/plane/1063al-independent-review/RESULT.md`; rejected 1063ak and all
  predecessor bytes remain immutable. This candidate uses new v4 authority
  contracts. Do not reuse 1063ak authority or assemble mixed runtime bytes.
- Write only to a new `audit/plane/1063an-independent-review` directory and your
  isolated fixture temporary trees. No candidate/predecessor edits, Git writes,
  PR/YouTrack changes, live host contact, credentials, approvals or live staging.
- WSL Ubuntu root and Windows Python are available. All Linux tests must use
  private network/mount namespaces. NAS calls remain intercepted. Real ownership
  and bind-mount tests touch only test-owned temporary paths.

## Suite 1: corrected dispatch and receipt acceptance

Steps:

1. Verify the exact candidate seal and source lock, read its complete procedure,
   active source, tests and author evidence, and compare changes with rejected
   1063ak and the 1063al findings. Verify all historical/local byte locks.
2. Run candidate verification and tests in normal and optimized Windows Python.
   Expect 31 discovered tests, 9 applicable passes and 22 explicit Linux skips.
3. Run candidate tests in normal and optimized WSL Linux/root, each under
   `unshare --net --mount --propagation private`. Expect 31 passes without skips.
4. Independently challenge the two fixed gaps. Delaying final lineage/descriptor
   validation must not execute an expired fchown/fchmod. Delaying receipt ancestry,
   pending sync or publication sync must not return acceptance after expiry.
5. Challenge RENAME_NOREPLACE collisions, directory-fsync failure, prepared JSON
   masquerading as acceptance, recorded preparation/publication/completion times,
   parent capture of normal return and predecessor lineage. Check that no
   unsupported syscall or failure can silently fall back to overwriting/replay.
6. Add small inert controls for any uncovered concerns; do not weaken predicates.
   Verify exact source/manifest preservation after testing. Write RESULT.md,
   command outcomes and any reproductions in the new review directory.

Expectations:

- Report dataset ACCEPT or REVISE for these exact bytes, export WITHHELD and
  topology DESIGN_ONLY. No live host, installation, durability-on-NAS or authority
  acceptance follows a fixture PASS.
- Every failure has exact source locations and a concrete reproduction or source
  proof. Do not infer correctness solely from a green author suite.
- Persistent pending/published PREPARED files cannot themselves establish an
  accepted completion. A failed publication or fsync cannot return a normally
  accepted bundle. Scalar admission must occur after expensive validation, with
  final clock checks before successful return.
- Any ACCEPT explicitly identifies the parent wrapper's remaining obligation to
  capture only a normal return into a protected handoff; it does not accept a
  wrapper that reconstructs success from files after an exception.
- Seal the review report/evidence and report the preserved candidate hash. Do not
  modify the candidate or issue an operational decision. Do not spawn agents.
