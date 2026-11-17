# Export transaction wrapper author verification

Author inert verification PASS: fifteen Linux/root tests pass in both normal and
optimized isolated bytecode-free Python (`-I -B` and `-I -B -O`) inside private
network and mount namespaces. Windows passes six portable protocol, authority and
continuity tests and explicitly skips nine Linux/root private-file cases in both
modes. Exact tested source hashes, commands and output hashes are retained in
`test-evidence.json`.

The wrapper pins complete `1063ap`, `1063ar`, `1063bg`, `1063bh`, `1063bi` and
`1063bj` payloads and review verdicts, binds the protected `1063as` dataset
predecessor handoff without copying private metadata out of `/var/lib`, enforces
dual-source bootstrap verification (`parent_export.py` + `export_journal.py`),
enforces short-lived `ra8ci-1063ap-nfs-impact-v4` + `ra8ci-1063bk-apply-v1` +
`ra8ci-1063bk-receive-v1` decisions, retains both `transaction/` and `nfs-journal/`
records, proves an exact `exportfs -r` reload across `sharing.nfs.create` with
preserved existing clients/workers/exports, and writes `export-receipt.json` only
upon normal `receive` completion.

Independent wrapper review (`1063bl`) is PENDING. No NAS staging, export mutation,
reload, live authority or downstream PVE/plane readiness is claimed in this package.
All upstream packages and reviews remain byte-unchanged and bound by
`dependency-lock.json`. See `PROCEDURE.md` and `tests/ra8ci-nfs-export-transaction.md`.
