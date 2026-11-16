# Independent RA8CI-105 corrected storage review

For exact 1063am manifest
`20b06e80a9bf9c18ef82d44e3107c06f79f90ec086bb32b282c9fc7a8f287a88`:

- Dataset runtime: **REVISE** for the installed CLI collector incompatibility below.
- Export: **WITHHELD**; the executable export path explicitly refuses.
- Topology: **DESIGN_ONLY**.
- Live staging, installation, execution, NAS durability and operational authority acceptance: **NONE**.

This reviewer used only this new review directory and isolated fixture temporary
trees. No candidate/predecessor modifications, Git writes, live contact, credentials,
PR/YouTrack actions, authority decisions or subagents were performed. Parent-supplied
read-only CLI evidence is identified separately from this reviewer's offline work.

## Blocking finding F1: installed plain-string version output cannot be collected

In `../1063am-storage-correction/metadata_v3.py`, snapshot's host dictionary passes
`checked_query(['/usr/bin/midclt', 'call', 'system.version'])` directly to
`json.loads` (line 366). The installed CLI emits `TrueNAS-25.04.0` followed by a
newline, rather than a JSON string. That 16-byte output hashes to
`bf761917628f0ee7e21deace7bc6605ea3bd8b77c1fc88c11de683ba3c2c153d`.

The parent's separate read-only diagnostic recorded rc 0, empty stderr and
JSONDecodeError. Its bounded evidence is copied here as parent-cli-shape.json;
the original is `../1063ao-readonly-nfs-inspection/cli-shape.json`. This reviewer
made no host call and does not infer any other installed behavior from it.

`reproduce_version_shape.py` runs the unmodified snapshot with its query boundary
fully intercepted, inert binary bytes, and the exact hashed version bytes. Both
isolated Linux normal and optimized runs reproduce JSONDecodeError at that parse,
before path inspection or any mutation. Every unexpected query is refused. The
author suite replaces snapshot with FakeNas.collect and therefore misses this
production collector defect. A normally configured default NasAdapter cannot
reach dataset admission on this installed CLI. This is a usability/compatibility
blocker that fails closed, not evidence of unauthorized mutation.

Correct the collector in a fresh complete versioned candidate, with a regression
test for the installed string shape and refusal of malformed/unsupported versions.
Preserve 1063am and all predecessor bytes. A passing injected collector suite
does not establish installed schema or whole-host collector compatibility.

## Favorable bounded findings on the two predecessor deadline defects

The 1063al ownership defect is corrected in the reviewed dispatch path:
transaction_v3.py lines 71, 87 and 95 place scalar admit immediately before the
fixed command/fchown/fchmod calls, after expensive checks. The existing new
lineage-delay controls pass for both real descriptor syscalls. Two additional
independent controls delay the final actual descriptor validation to exclusive
expiry; both refuse before the syscall and preserve UID 0/mode 0755 on the
test-owned directory. These controls exercise the real adapter, with an inert
guard and the real deadline predicate; the complete-flow author controls cover
the retained decision, package and metadata guard composition.

The 1063al receipt defect is corrected within the fixture-reviewed boundary:
trusted_fs.py publish (lines 151-181) writes/fsyncs pending evidence, verifies its
bytes and ancestry, then admits immediately before renameat2(RENAME_NOREPLACE).
The directory fsync must return before receive performs final clock/freshness
admission (transaction_v3.py lines 413-425). The author controls delay actual
ancestry, pending sync and publication sync and inject directory-sync failure;
none returns acceptance after expiry/failure. Publication collisions preserve
original bytes. Independent full receive controls additionally cover missing
libc symbol, ENOSYS, pending-file fsync EIO and a complete.json collision. They
raise without a normal accepted return; no overwrite/replay fallback is present.

The persisted pending/published JSON has RECEIVE_PREPARED status. It cannot pass
the accepted receipt schema in authority_v3.py predecessor (line 130 onward).
The normally returned bundle adds PARENT_RECEIVED and distinct preparation,
publication-admission and completion clocks, binding prepared bytes, fresh
readback, decision and full command lineage. Independent tampering with clocks
and substitution of persisted prepared JSON is rejected. The suite records the
distinct 1000/1002/1003 clocks and rejects modified receipt fields and incomplete
or failed command sets.

These favorable findings do not override F1 or accept a parent wrapper. Any
future separately reviewed wrapper must capture only receive's normal return
directly into its protected dataset-predecessor handoff. It must never reconstruct
success from complete.json/pending files after an exception. No such wrapper,
interpreter/import staging, installed libc/filesystem contract, real-host schema,
current collision/capacity/UID slots, metadata preservation on NAS, or actual
durability is accepted by this review.

## Executed evidence and preservation

Windows normal and optimized modes each pass 31 discovered tests: 9 applicable
passes and 22 explicit Linux/root skips. Isolated WSL Ubuntu root normal and
optimized modes each pass all 31 with no skips. Seven independent controls pass
in both Linux modes, with two further normal/optimized version-shape reproductions.
Every Linux invocation uses `unshare --net --mount --propagation private`.
NAS query dispatch remains intercepted. Actual chown, chmod and bind-mount tests
touch only fixture-owned temporary paths; no raw operational output is retained.

Both candidate-verifier modes pass the exact seal. All 159 historical/local
antecedent files match their locks: 73 preparation, 39 historical review, 5 partial
draft, 24 rejected candidate, and 18 prior independent review files. The initial
antecedents command used the current checkout as historical root, where ai/aj
are absent; that setup failure is retained in commands.json/antecedents.log.
The corrected command uses the historical scratch audit root and passes; see
historical-verification.json and antecedents-correct-root.log. run_review.py now
uses that correct root for repeatability. The correction did not alter packages.

The 67 current candidate/ak/al working files match HEAD Git blobs exactly;
see git-byte-check.json. `.gitattributes` has `audit/plane/** -text`, preserving
sealed mixed-ending bytes. preservation.json shows exact before/after equality
for the current candidate and local predecessors. Final-verification.json
rechecks candidate payload membership/hashes and all historical/local locks.
Commands, exit codes and log hashes are retained beside this report. Review
SHA256SUMS.json and MANIFEST.sha256 seal this report and its evidence only;
they are not execution authority or an operational decision.
