# RA8CI-105 installed NAS collector verification

## Prerequisites

- The parent verified SSH profile `truenas` with strict host-key checking and
  noninteractive sudo. Use that existing profile and trust configuration. Do not
  request/read credentials or disable host checks.
- Current collector source is under `audit/plane/1063ap-storage-correction`.
  Its only functional metadata change from reviewed 1063am is parse_version:
  support the exact installed plain `TrueNAS-25.04.0` line and its JSON-string
  equivalent; reject mismatched releases/types. Capture exact source hashes.
- This is one bounded read-only test, not authority or a storage transaction.
  No dataset/export/service/VM/CT/state/credential operation, local NAS staging,
  install, temporary file, package import cache, approval or operational journal
  may be created. No Context/apply/receive/NasAdapter.execute invocation.
- Report only to new `audit/plane/1063aq-readonly-collector-validation` using JSON
  and Markdown. No Python helper source in the report directory. Do not modify
  the candidate, old evidence, Git, PRs or YouTrack. No subagents.

## Suite 1: actual read-only collector and admission observations

Steps:

1. Read the complete trusted_fs.py, plan_v3.py and metadata_v3.py. Confirm invoking
   snapshot only issues fixed read-only middleware/ZFS queries and filesystem
   inspections. Hash those exact three source files.
2. Use one pinned, bounded SSH session with BatchMode, StrictHostKeyChecking=yes,
   finite connection/server-alive bounds and sudo -n python3 -B. Load only those
   three sources into in-memory Python modules in dependency order, without NAS
   filesystem staging. Invoke metadata_v3.snapshot and preconditions for
   nas-dataset. Do not invoke any mutating helper. Shell/Python input must be sent
   safely through stdin or equivalent bounded encoding, never interpolated raw.
3. Keep complete dataset/export/schema/client/account definitions in remote
   memory. Return only the collector/admission verdict, static guard error label
   if refused, acquisition clocks, supported version, pool health, counts/hashes,
   available bytes, target dataset/path presence and UID/GID vacancy booleans.
   Do not persist raw stdout/stderr or private metadata definitions. Record
   unknown/failure rather than inferring a cause from an exit code.
4. Compare local source hashes after execution. Write the classified outcome and
   source bindings into the report directory, then seal those report bytes.

Expectations:

- Plain installed CLI version parsing succeeds; malformed or unsupported output
  remains a refusal. Existing namespace/dataset/ownership/capacity guard failures
  are faithfully reported and are not repaired.
- Any PASS is read-only metadata compatibility evidence, not independent runtime
  acceptance, current deployment authority, NFS reload acceptance or readiness.
- No mutation is performed and no external private metadata/secret content is
  written. If the single inspection fails, preserve a classified report and stop;
  do not repeat the inspection or broaden access implicitly.
- Report exact observed compatibility/refusal, source hashes and limitations.
