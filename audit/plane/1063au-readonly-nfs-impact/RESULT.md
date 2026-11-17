# Shared NFS impact observation

One read-only NAS observation completed. The service unit is active/exited and
reloadable. Six exports are enabled. Three established TCP connections to port
2049 and three nfsd client directories were observed. Those counts are a point
in time; they do not identify workloads, prove all clients are active, or prove
that no other NFS/UDP workload exists. No private client addresses or export
definitions were persisted. No export or service mutation occurred.

The installed nfs.py and service.py byte hashes match the preserved primary
sources from 1063ai-final-acceptance. In nfs.py:480-489, export creation inserts
its datastore record before calling the shared NFS reload. service.py:357-373
runs generation and reload hooks, then tests service state; a true return is not
proof of continuity for existing clients. The installed unit has a nonempty
ExecReload containing exportfs and -r. This affects the shared export table; the
six existing exports are in the impact scope. Failure after datastore insertion
must not trigger an implicit create retry.

Export acceptance remains WITHHELD. Before a new export, the exact continuation
must bind the received dataset, preserve existing export identities/definitions,
review installed reload hooks and full unit semantics, and define client-aware
continuity checks and an accepted operation window. This observation supplies no
zero-disruption guarantee, operation authority, cleanup or rollback authorization.
Dataset-only preparation does not run the NFS reload.

result.json retains the exact read-only collector source, its hash, sanitized
parsed results and transport return code. Raw SSH stdout/stderr were discarded.
