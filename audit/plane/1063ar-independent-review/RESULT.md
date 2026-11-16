# Independent installed-compatible storage review

For exact candidate `1063ap-storage-correction`, manifest
`ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80`:

- Dataset runtime: **ACCEPT**, bounded to the reviewed inert runtime fixtures and installed-collector compatibility evidence.
- NFS export: **WITHHELD**.
- DB-only CT topology: **DESIGN_ONLY**.
- Live staging, mutation, execution authority, operational readiness and real-host durability: **NONE**.

No blocking finding remains within this scope. This acceptance excludes any unimplemented or unreviewed parent wrapper. The separately reviewed parent wrapper must capture only a normal accepted `receive` return directly into a protected dataset-predecessor handoff. It must never reconstruct acceptance from `complete.json` or pending prepared files after an exception. Exact trusted interpreter/import staging, installed syscall/filesystem behavior, fresh host metadata, retained authority and one-shot operation/receive review remain separate gates.

## Findings and independent challenges

**F1, corrected installed CLI parser.** `metadata_v3.py:304-311` accepts the exact supported plain line and equivalent JSON string. The exact observed 16-byte line is `TrueNAS-25.04.0` plus LF, SHA-256 `bf761917628f0ee7e21deace7bc6605ea3bd8b77c1fc88c11de683ba3c2c153d`. An independent test checks those bytes and eleven malformed, release or type refusals. A second independent control invokes the unmodified full `snapshot` twice with the seven query responses, binary bytes and filesystem/account boundaries intercepted. Both version shapes traverse the real collector successfully. Unexpected queries and binary reads refuse. No host command is dispatched.

The one actual read-only observation in 1063aq remains separately attributed. Its recorded collector/admission PASS does not establish current state. All three observed source hashes (metadata_v3.py, plan_v3.py, trusted_fs.py) equal the candidate bytes before and after this review. See `final-verification.json`. The record reports 6.134 seconds acquisition, ONLINE pool, absent target/path, free numeric slots and 30,877,122,620,368 available bytes. This review performed no fresh host observation.

**F2, scalar dispatch and descriptor continuity retained.** `transaction_v3.py:204-224` places a single fresh metadata/created-identity/lineage check inside the adapter's actual dispatch guard. `NasAdapter.execute:82-96` validates the pinned target before and after that guard and runs scalar admission immediately before fchown/fchmod. The fixed command path runs scalar admission at line 71 after its full guard and exact operation check. Independent controls delay the last real descriptor validation to exclusive expiry and verify neither real ownership syscall is called. A new independent fixed-command control consumes the deadline in its guard and verifies subprocess dispatch is never called. The author suite also delays the complete-flow lineage guard before both real fixture descriptor syscalls. These controls compose with source inspection, rather than claiming the standalone adapter controls validate every context predicate themselves.

**F3, reduced snapshots preserve the original bound.** The five apply observations are before, created checkpoint, fchown dispatch, fchmod dispatch and after. Each actual descriptor dispatch retains one fresh observation, lineage checks, pinned validation and scalar admission. Author count verification and an independent full-flow control both confirm five observations. With each synthetic acquisition consuming seven seconds, apply finishes at fixture clock 1035 and records the precise event sequence in `independent-extra-normal.log`. A separate independent control extends only the fixture apply decision to 1100 and consumes thirteen seconds per acquisition. Apply refuses at 1065 before publishing postconditions, proving the original preflight snapshot still expires under the unchanged 60-second predicate (`metadata_v3.py:25,284-292`, `transaction_v3.py:269-274`). No timeout or freshness bound was widened. The seven/thirteen-second schedules are inert controls, not measured production transaction timings.

**F4, prepared evidence cannot become acceptance after failed publication.** `trusted_fs.py:151-181` exclusively writes/fsyncs pending bytes, reads and validates those bytes, requires libc renameat2(RENAME_NOREPLACE), admits immediately before atomic publication and fsyncs the directory. `transaction_v3.py:415-438` requires final current freshness/deadline checks before returning the accepted bundle. The persisted JSON remains RECEIVE_PREPARED. Independently tested missing symbol, ENOSYS, pending fsync EIO and publication collision all raise without a normal accepted return. Collision retains original bytes and separate pending evidence. Independent publication-fsync expiry leaves only prepared status without accepted end/admission fields. Author controls additionally cover delayed ancestry, pending/publication fsync expiry and publication-directory fsync failure. There is no fallback overwrite or replay.

**F5, predecessor lineage remains complete.** `authority_v3.py:130-214` requires the complete verified dataset journal and accepted receipt schema, prepared-byte binding, command bindings, ordered preparation/admission/completion clocks, separate receive decision, GUID and fresh structural/lineage continuity. Independent controls reject persisted prepared JSON and modified admission, end and preparation clocks. The author suite rejects every changed receipt field and missing, extra, failed or rebound command records. Fixture success never certifies a parent wrapper or authorizes reconstruction of an accepted bundle after an exception.

The export apply branch still refuses before transaction reservation or dispatch (`transaction_v3.py:281-290`). Topology remains a design without PVE/guest execution. No exported namespace, service reload, shared-service continuity, SeaweedFS authorization, SQL restore or timer behavior is accepted here.

## Executed suite

| Execution | Discovered | Pass | Explicit skip | Exit |
| --- | ---: | ---: | ---: | ---: |
| Windows normal | 33 | 10 | 23 | 0 |
| Windows optimized | 33 | 10 | 23 | 0 |
| WSL Ubuntu Linux/root normal | 33 | 33 | 0 | 0 |
| WSL Ubuntu Linux/root optimized | 33 | 33 | 0 | 0 |
| Independent retained controls normal / optimized | 7 each | 7 each | 0 | 0 |
| Independent new controls normal / optimized | 6 each | 6 each | 0 | 0 |

Both package verifier modes and both antecedent verifier modes pass. Exact test commands, working directories, exit codes and output hashes are in `commands.json`. Every Linux test invocation uses `unshare --net --mount --propagation private`, as root. The temporary fixture paths belong to those tests. Actual ownership/mode/bind-mount operations affect only their own fixture directories. Query dispatch is intercepted. Test bytecode writing is disabled with `-B`.

Controls were executed from existing immutable inert source or the OS temporary directory, never from a new Python helper in this repository. `control-sources.json` retains exact executed source bytes as hexadecimal, readable UTF-8 source and source hashes. No old run_review.py driver was run. All report payloads are JSON, Markdown or logs. The integration-testing skill supplied the suite workflow. The supplied single-suite specification explicitly forbids further subagents, so this delegated reviewer executed it directly.

## Preservation and seals

The candidate's exact membership, final manifest, payload hashes and complete runtime source lock verify. The author's earlier tested manifest differs because final evidence/report sealing changes package payload bytes. This independent review actually tested the exact final manifest above, with verifier passes on both sides of execution.

All 219 locked predecessor files verify: 117 historical (73 preparation, 39 acceptance, 5 partial drafts) and 102 local (24 ak, 18 al, 25 am, 27 an publication, 4 ao, 4 aq). Historical and current roots were used distinctly. The original an archive hashes to `9977da4ae1b2a8857720cac00c48898af053496da325fd79d5e235c967e5f8f6`; its original embedded manifest `fcca3f239c200574c7c2a4259ef848253873e1267d46b7a0dd408c47e89e8733` and every sealed payload member verify. Its PUBLICATION-NOTE explicitly distinguishes parent-formatted helpers and the publication seal from the original executed review. See `archive-verification.json`.

All 127 local candidate/predecessor files equal published HEAD Git blobs at `dad2c0964941b5800e5284461344988c47f44795`. All 127 also retain exact before/after membership and hashes. `before.json`, `git-byte-check.json` and `final-verification.json` provide the evidence. Git status contains only this new review directory. No candidate/predecessor edits, Git writes, credentials, host contact, approvals, PR/YouTrack actions or subagents were performed.

`SHA256SUMS.json` and `MANIFEST.sha256` seal this report and evidence only. They provide no live authority.
