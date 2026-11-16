# Independent RA8CI-105 storage review

Verdicts for exact 1063ak manifest
`dea9b2b7373c6ab6739e7c3552d33180c6766e33c05bc504b694245846ac15db`:

- Dataset runtime: **REVISE**.
- Export: **WITHHELD**, as explicitly implemented in the candidate.
- Topology: **DESIGN_ONLY**.
- Live staging/execution/operational acceptance: **NONE**.

The sealed candidate is preserved. No candidate/predecessor edits, live contact,
credentials, NAS/PVE commands, operational approvals, issue updates, PR changes,
Git writes or subagents were used in this review. Changes are confined to this new
review directory and test-owned private Linux fixture trees.

## Confirmed blocking findings

### F1: ownership mutations can execute after authority expiry

Locations: `../1063ak-storage-correction/transaction_v3.py`, dispatch_guard at
line 193, final lineage comparison at line 200, and NasAdapter.execute at lines
80, 83 and 90.

The dispatch guard checks authority and collects fresh metadata, then performs
created-identity and full lineage comparisons. There is no final authority check
after those comparisons. NasAdapter.execute invokes that guard immediately
before fchown/fchmod, but the guard itself can return after its authority expires.
The following guard after execute detects expiry only after the mutation.

`reproduce_dispatch_expiry.py` uses the unmodified run_operations and
NasAdapter.execute implementations, FakeNas for metadata/create, and actual
fchown/fchmod on a test-owned directory. Its only delay injection advances the
controllable fixture clock after the original final lineage comparison succeeds.
No lineage predicate is weakened. Separate controls reproduce both operations:

- fchown returns at clock 1050, the exclusive authority expiry, with the fixture
  directory actually owned by UID 100980.
- fchmod returns at clock 1050 with the fixture directory actually at mode 0700.
- apply then raises `expired/future/overlong authority`, retaining UNKNOWN, but the
  prohibited-after-expiry operation already happened.

Required correction: place the final current-authority check after all potentially
lengthy metadata, preservation, descriptor and lineage validation, at the actual
dispatch boundary. Add both descriptor mutation controls to the author suite.
They must refuse before fchown/fchmod is called when comparison consumes the
remaining deadline. Preserve the partial journal without replay or cleanup.

### F2: receive can publish and return success after authority expiry

Locations: `../1063ak-storage-correction/transaction_v3.py`, receive at lines
382-384, and `../1063ak-storage-correction/trusted_fs.py`, create at line 122
with its additional validation at line 125 and writes/fsync afterward.

Receive checks its decision and fresh readback immediately before calling
Directory.create for complete.json. Directory.create then performs another full
ancestry validation and filesystem I/O without an authority callback. There is
no check after creation before receive returns the accepted bundle. Receipt ended
is sampled even earlier, so it can conceal the expired actual commit/return time.

`reproduce_commit_expiry.py` constructs the real successful apply journal and
separate receive decision using the author's inert fixture. While the unmodified
Directory.create executes complete.json, the control advances the fixture clock
after its original ancestry validation. It otherwise performs the real file
creation, writes and fsyncs. The result is:

- authority expiry: 1050;
- actual clock on completed creation/return: 1061;
- complete.json exists and receive returns PARENT_RECEIVED normally;
- receipt ended remains 1000.

Required correction: make success-receipt persistence guard-aware after its own
validation, and recheck current authority/freshness across commit I/O before
returning an accepted bundle. Bind the recorded successful end time to that
boundary. Expiry or persistence failure must yield UNKNOWN and must not leave
an independently consumable accepted completion merely because JSON exists.
Add a delayed-create/commit regression control, distinct from slow metadata
readback, which the current author suite already covers.

## Future correction guidance, not acceptance

A cheap scalar authority/freshness admission after all expensive validation is an
appropriate direction for the next candidate. If completion uses a fsynced pending
receipt and atomic no-replace publication, specify publication as the commit point
and distinguish prepared time from publication-admission time. Pending evidence
must never satisfy predecessor acceptance. Rename/no-replace or directory-fsync
failure must never produce a normally returned accepted bundle. Those are review
requirements for future exact bytes; no unimplemented correction is accepted here.

## Verification

The existing author suite passes unchanged: Windows normal and optimized modes
run 23 tests with 14 explicit Linux/root skips; isolated Linux/root normal and
optimized modes pass all 23 without skips. Both package-verifier modes pass.
These passes do not cover F1 or F2. See tests.json and its log files for exact
commands, exit codes, test counts and hashes.

Both independent reproductions run only in private network/mount namespaces.
See reproductions.json and the individual normal/optimized logs for exact control
results. The source files here are the complete inert reproductions, not
operational adapters. NAS metadata dispatch is patched to refuse.

The candidate source lock, final manifest and public predecessor bytes are
rechecked after review. See final-verification.json. No old source checkout is
reset, and no historical full source-HEAD or current-live-state claim is made.

Fix only these bounded deadline-boundary defects in a new versioned candidate;
keep 1063ak byte-exact. A new independent review must assess that corrected exact
package before any separate parent staging/live proposal. Export and topology
retain the separate limits above.
