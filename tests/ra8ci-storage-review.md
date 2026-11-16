# RA8CI-105 storage candidate independent verification

## Prerequisites

- Review the exact candidate in `audit/plane/1063ak-storage-correction` at commit
  `5d4cde5`. Its manifest SHA-256 is
  `dea9b2b7373c6ab6739e7c3552d33180c6766e33c05bc504b694245846ac15db`.
- Preserve the candidate and every predecessor byte. Write findings only into a
  new `audit/plane/1063al-independent-review` directory. No source fixes during
  review. Do not stage authority, invoke a live adapter, contact any server,
  read credentials, change Git state, update YouTrack, or create/update a PR.
- Windows Python and WSL Ubuntu Linux/root are available. Linux fixtures must run
  in independent network and mount namespaces using unshare. NAS metadata calls
  are intercepted by the fixture. Test-owned files/mounts remain inside its
  `/root/ra8ci-1063ak-*` temporary tree.
- This suite is independent authoring/review evidence. It cannot authorize a
  live operation, accept the intentionally withheld export adapter, or certify
  storage protocol/durability on real NAS/PVE/guest infrastructure.

## Suite 1: exact package and dataset runtime acceptance

Steps:

1. Read RESULT.md, PROCEDURE.md, all active runtime modules and the tests. Verify
   the exact manifest in normal and optimized Python and compare runtime source
   locks with the manifest and test-evidence.json.
2. Run the existing suite on Windows in normal and optimized modes. Expect nine
   applicable passes and fourteen explicit Linux/root skips in each run.
3. Run the suite on WSL Linux/root in private mount/network namespaces, normal and
   optimized. Expect all twenty-three tests to pass without skips.
4. Independently exercise gaps beyond the author's examples. Inspect command
   dispatch and receipt commit ordering, expiry between checks and filesystem
   writes, inode/mount replacement, preflight/GUID lineage, full stable metadata
   preservation, receive/predecessor command records and exclusivity. Add inert
   reproductions in the new review directory when useful. Do not dispatch NAS,
   PVE, SSH or guest commands. Linux fixture mount operations must be isolated.
5. Verify the candidate is unchanged. Write RESULT.md and machine-readable test
   outcomes/reproductions in the review directory.

Expectations:

1. The candidate seal and all payload hashes match the pinned values before and
   after review. No original or predecessor file is modified.
2. Named test counts and skips match the results above. Distinguish test failures
   from setup failures and report exact commands and exit codes.
3. Every blocking finding has a concrete source location, consequence and inert
   reproduction or an exact source proof. A passing author suite alone is not
   evidence that no blocking defect exists.
4. The report gives separate verdicts: dataset runtime ACCEPT or REVISE; export
   WITHHELD; topology DESIGN_ONLY. ACCEPT applies only to the named sealed
   package's bounded dataset runtime and excludes live staging/execution.
5. If REVISE, list the smallest necessary correction and verification work. Do not
   edit the candidate or issue an operational approval. No self-review claims.
