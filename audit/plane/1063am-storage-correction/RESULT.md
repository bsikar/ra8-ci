# RA8CI-105: 1063am deadline correction candidate

**UNAPPLIED. Author verification passed; a new independent verdict is pending.**

1063al independently rejected 1063ak for two reproduced deadline gaps despite
its passing tests. This new namespace preserves the old candidate and review.

The bounded changes add final scalar authority/freshness admission directly at
subprocess/fchown/fchmod dispatch after expensive checks. Receipt preparation is
fsynced before an immediately admitted atomic no-replace publication; successful
directory fsync and fresh authority are required before returning acceptance.
Persisted JSON remains RECEIVE_PREPARED, with no independently accepted status.
The returned v4 bundle binds preparation, publication admission and completion
times, prepared bytes and the full command/readback lineage. Prepared files
cannot satisfy predecessor acceptance. The libc renameat2 requirement is explicit.

The export phase remains refused; DB-only CT topology remains design-only.
No old artifacts, keys, state, services, datasets, exports or guests are modified.
Parent read-only NAS access and public NFS service/source metadata were checked;
those observations are not operational authority or client-continuity acceptance.

See test-evidence.json for actual author verification results, PROCEDURE.md for
handoff boundaries, previous-local-artifacts.json for exact 1063ak/1063al locks,
and source-lock.json for active code provenance. Independent review must target
this complete candidate's final manifest, not the rejected 1063ak seal.

Author verification: Windows normal/optimized modes pass 9 applicable tests and
explicitly skip 22 Linux/root tests; isolated Linux/root normal/optimized modes
pass all 31 tests with no skips. The eight added controls cover both expired
ownership syscalls, expiry in receipt validation and pending/publication sync,
publication collision, directory-sync failure, and prepared-vs-accepted lineage
with distinct clocks. The exact 159 historical/local predecessor files and their
seals are checked by verify_antecedents.py with both root arguments.

The test-evidence manifest precedes the report refresh; active runtime hashes
are unchanged after those tests. The final seal covers all candidate bytes.
