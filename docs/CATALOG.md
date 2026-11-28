# Catalog maintenance

Edit the external task manifest in `catalog/tasks.json` and run
`just catalog-regen` to validate it and refresh its canonical SHA-256
in `catalog/sha256.txt`. The recipe uses the pinned BenchCI source from
`BENCHCI_SOURCE_DIR` or a sibling BenchCI clone. Set `RA8CI_ENGINE` to an
already built engine to validate against that binary.
The recipe refreshes the pin only after that engine reports the exact
digest of the external catalog it loaded.

## Reviewing a catalog change

The digest pin is the review boundary: a PR that changes `tasks.json` must
carry the `sha256.txt` re-pin in the same change, and the engine rejects a mismatched pin. A change is reviewed as:

1. Run `just catalog-regen` and read the checklist it prints: the task set
   added or removed against HEAD, every changed scope, tier, OS, deadline or
   board-policy row, and the `ra8ci:<tool>` programs the manifest names.
2. A task naming a new tool needs that tool registered in the engine's
   `reviewedToolPrograms` and gate dispatch in the same change; a removed
   task needs its runner leases and spool rows retired.
3. After review, the digest recorded on an attempt, a HIL claim or a local
   spool entry is how a row is reconciled against the binary that ran.
