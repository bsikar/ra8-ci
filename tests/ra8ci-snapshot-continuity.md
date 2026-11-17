# Independent snapshot continuity review

## Prerequisites

Read exact sealed 1063az-snapshot-continuity candidate and dependency-lock.json.
Verify manifest, exact membership/source lock and all dependency bytes before and
after review. No candidate/predecessor changes. No subagents/Git/PR/YouTrack actions.
Report only in a NEW audit/plane/1063ba-independent-continuity-review directory.
Temporary helper source stays in OS temp and is retained readably in report JSON;
no .py report helpers. AP/AS modules and original received bundle remain immutable.

One read-only SSH to truenas is allowed ONLY after source review and inert tests
have no blocking findings. Use strict keys, BatchMode, bounded connect/alive limits,
timeout120s and sudo -n Python -I -B. No remote writes/staging/Context/mutators,
apply/receive replay, service/export action, secrets, cleanup or retry. Keep full
NAS metadata and private handoff in remote process memory, discard raw streams.

## Suite

1. Inspect policy and requirements in README. Verify it validates original history
   rather than reconstructing a failed result, and current desired/host/exposure/
   freshness/capacity independently. Challenge whether snapshot type, parent,
   target/descendant exclusion, strictly advancing clock/source and every other
   property/structural invariant are enforced. No relaxed AP source or live authority.
2. Run test_bridge.py on Windows normal/optimized and Linux/root normal/optimized
   using -I -B (-O) and Linux unshare private network/mount namespaces. Expect nine
   tests, eight portable passes/one explicit skip Windows; all nine Linux/root pass.
3. Add at least two independent inert controls for an untested policy boundary or
   privacy/freshness case. Record exact source/commands/results and limitations.
4. If source and controls pass, author a minimal pinned in-memory read-only
   collector. Verify AV normal receive and protected handoff bytes, original boot,
   host and receipt hash/GUID; hash-pin AP and AZ source before imports. Collect one
   fresh snapshot and invoke exact qualify(modules,bundle,current). Validate normal
   result and original bindings; output only its hashes/classification, capacity,
   counts and fresh clocks. No private dataset/snapshot names or definitions.
5. Classify independent pure-library acceptance and separate actual read-only
   qualification truthfully. A refusal is UNKNOWN with a fixed checkpoint/public
   literal predicate, no guessed cause and no retry. A PASS establishes bounded
   continuity under this exact policy, never export or operation authority. Original
   AW/AX UNKNOWN records remain unchanged; export WITHHELD, topology DESIGN_ONLY.
6. Recheck all candidate/dependency hashes and seal JSON/Markdown/log report with
   SHA256SUMS.json/MANIFEST.sha256. Record one host contact and no retries.
