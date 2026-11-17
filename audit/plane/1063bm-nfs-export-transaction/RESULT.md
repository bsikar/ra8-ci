# Export transaction wrapper author verification (`1063bm`)

Author inert verification PASS: seventeen Linux/root tests pass in both normal and
optimized isolated bytecode-free Python (`-I -B` and `-I -B -O`) inside private
network and mount namespaces. Windows passes eight portable protocol, authority,
continuity, target-export security and receipt-reconstruction tests and explicitly
skips nine Linux/root private-file cases in both modes. Exact tested source hashes,
commands and output hashes are retained in `test-evidence.json`.

`1063bm` remediates all blocking and non-blocking findings from independent review
`1063bl` (`BK-1`, `BK-2`, `BK-3`) while leaving `1063bk` and `1063bl` byte-immutable:
`verify_export_receipt` reconstructs all 22 `ra8ci-1063bm-prepared-v1` and 25
`ra8ci-1063bm-complete-v1` fields directly from verified `stage`, `retained`,
`retained_nfs`, `decision`, `fresh` and `fresh_nfs` evidence and enforces both
`retained -> fresh` and `fresh -> current` metadata and NFS continuity;
`parent_export.receive` invokes `verify_export_receipt` on read-back
`export-receipt.json` prior to returning public success; and `verify_nfs_post_invariants`
enforces all active target export security, host, path and nobody anonymous-mapping
predicates matching `1063bg/nfs_probe.py:postconditions`.

Independent wrapper review (`1063bn`) is PENDING. No NAS staging, export mutation,
reload, live authority or downstream PVE/plane readiness is claimed in this package.
All upstream packages and reviews remain byte-unchanged and bound by
`dependency-lock.json`. See `PROCEDURE.md` and `tests/ra8ci-nfs-export-transaction.md`.
