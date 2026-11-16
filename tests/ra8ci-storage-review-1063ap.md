# RA8CI-105 installed-compatible storage candidate review

## Prerequisites

- Exact candidate: `audit/plane/1063ap-storage-correction`, manifest
  `ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80`.
- Historical root for preservation verification is
  `C:\Users\sikar\.t3\scratch\2026-10-22-pull-all-the-youtrack-tickets-1a40946c\audit\plane`.
  Local root is this worktree's `audit/plane`. Do not substitute one for the other.
- 1063ak and 1063am are rejected, immutable predecessors. 1063al found deadline
  gaps; 1063an found JSON-only version decoding. The original 1063an seal and
  all original bytes are archived in its ORIGINAL-SEALED-REVIEW.zip; its
  PUBLICATION-NOTE.md distinguishes parent lint formatting from review evidence.
- 1063ao classifies the installed plain CLI shape. 1063aq records one actual
  read-only NAS collector/admission PASS, with exact hashes for metadata_v3.py,
  plan_v3.py and trusted_fs.py. This review itself must not contact a live host.
- Write only JSON/Markdown, test logs and seals under a new
  `audit/plane/1063ar-independent-review`, plus test-owned temporary fixture paths.
  Do not add Python helpers to the repository report; put temporary controls in
  the OS temp directory and retain their exact source in JSON/Markdown evidence.
  No candidate/predecessor edits, Git writes, PR/YouTrack changes, credential
  reads, live staging/operations or subagents. Bytecode writes must be disabled.

## Suite 1: exact corrected package acceptance

Steps:

1. Read candidate source, RESULT/PROCEDURE, prior findings and evidence. Verify
   exact source/manifest locks and all 219 predecessor bytes, including the
   original archive. Check Git blob equality once the parent publishes this head.
2. Run package checks and tests normal/optimized on Windows. Expect 33 discovered
   tests, 10 applicable passes and 23 explicit Linux/root skips in each mode.
3. Run tests normal/optimized on WSL Linux/root in private network/mount namespaces.
   Expect 33 passes without skips. Never dispatch NAS/PVE/SSH/guest commands.
4. Independently challenge final scalar admission, descriptor revalidation,
   prepared-vs-accepted handoff, publication collision/syscall absence/fsync
   failures, commit expiry and predecessor lineage. Reuse retained inert controls
   only when they do not write old evidence; never run old run_review.py drivers.
5. Verify parser behavior against the exact observed 16-byte plain version and
   its JSON equivalent, with release/type/malformed-input refusals. Check that
   the three live-observed collector hashes still match this candidate.
6. Review the reduction of redundant snapshots: the actual descriptor dispatch
   must still perform one fresh metadata/lineage check, pinned revalidation and
   final scalar admission; the original 60-second preflight bound is unchanged.
7. Write a sealed independent report with exact commands, outcomes, source
   findings and before/after preservation. Do not issue operational authority.

Expectations:

- Dataset runtime verdict is ACCEPT or REVISE for the exact manifest. Export is
  WITHHELD; topology is DESIGN_ONLY. Live staging/execution/readiness are excluded.
- Every blocking finding has exact source locations and a concrete inert
  reproduction or source proof. A green author suite alone is insufficient.
- An ACCEPT names the remaining separately reviewed parent-wrapper obligation:
  capture only a normal accepted return into a protected handoff, never fabricate
  acceptance from prepared files after an exception. This review does not accept
  an unimplemented or unreviewed wrapper.
- Report files are byte-sealed. Candidate and predecessor bytes remain unchanged.
