# Separate RA8CI dataset diagnostic suite

## Prerequisites

Read audit/plane/1063ax-dataset-diagnostic/SCOPE.md and collector-source.json.
Collector SHA-256: 63644436c906f70df96cfa9a23f26530090aaf8b8b27209205f6f081e870d834.
AW remains UNKNOWN; this new scope must not replay staging/apply/receive.
Verify all AP/AR/AS/AT/AV seals, normal AV responses and AW original archive seal.
No subagents. No Git/PR/YouTrack actions. Do not edit any candidate/predecessor.

## Single diagnostic suite

1. Inspect exact collector source for read-only behavior. Verify its only executed
   operations are protected reads, in-memory AP imports and metadata queries.
   Validate every public exception literal against public AP require messages.
   Unknown text must be suppressed. No Context, adapter mutation or write call.
2. Before host contact, exercise main with inert collect stubs for a valid result,
   whitelisted ValueError and nonpublic error text. Confirm phase markers and
   typed UNKNOWN preserve private-text suppression. Record sources/results as JSON.
3. Build a bounded temporary driver from public AV normal responses and verified
   AP payload. Pin source hash before dispatch. One SSH to truenas is allowed:
   BatchMode, strict host keys, finite connect/server-alive limits, timeout120s,
   `sudo -n /usr/bin/python3 -I -B -`. No raw stdout/stderr persistence, no retry.
4. Validate parsed response contract/schema/bindings. Persist only public checks,
   hashes/counts, checkpoint and whitelisted predicate. Preserve UNKNOWN unless
   all required checks actually pass. Recheck local evidence unchanged. Seal report
   in the AX directory, retaining driver/controls as readable JSON, no .py files.

Expectations: reproducible diagnostic report with no mutation or replay and no
private exception/metadata leakage. A failing named check supplies only its actual
observed condition, not a guessed cause. Export WITHHELD, topology DESIGN_ONLY.
