# Catalog maintenance

The task catalog is the reviewed contract a BenchCI task runs under: its
scope, its deadline, and the exact argv of every step. Two copies live in
this repository:

- `tools/ra8ci/catalog/tasks.json`, the bundled manifest embedded in the
  in-tree engine build;
- `catalog/tasks.json`, the external manifest workers load, pinned by
  `catalog/sha256.txt` to the SHA-256 of the manifest's canonical JSON.

While both exist they must stay byte-identical. After RA8CI-159 deletes the
duplicated engine, `catalog/tasks.json` is the only manifest and is edited
directly.

## Regenerate and validate

One command regenerates the external manifest from the bundled one, re-pins
the digest, and validates the manifest with the engine:

    just catalog-regen

Set `RA8CI_ENGINE` to a built engine binary when the in-tree engine under
`tools/ra8ci` is older than the manifest it is asked to load (today it
predates the RA8CI-177 and RA8CI-179 tool ports, so it refuses the current
manifest with a missing-tool error):

    RA8CI_ENGINE=/path/to/benchci just catalog-regen

The digest is computed by `scripts/catalog/canonical_digest.go`, which
mirrors the engine's canonical JSON rules (exact number literals, re-encoded
and hashed); the engine validation step proves the pin, because the engine
refuses a manifest whose digest does not match the pin it is given.

## Reviewing a catalog change

The digest pin is the review boundary: a PR that changes `tasks.json` must
carry the `sha256.txt` re-pin in the same change, and `catalog-regen` fails
the build when they disagree. A change is reviewed as:

1. Run `just catalog-regen` and read the checklist it prints: the task set
   added or removed against HEAD, every changed scope, tier, OS, deadline or
   board-policy row, and the `ra8ci:<tool>` programs the manifest names.
2. A task naming a new tool needs that tool registered in the engine's
   `reviewedToolPrograms` and gate dispatch in the same change; a removed
   task needs its runner leases and spool rows retired.
3. After review, the digest recorded on an attempt, a HIL claim or a local
   spool entry is how a row is reconciled against the binary that ran.
