# RA8CI-105 parent dataset wrapper review

## Prerequisites

Review only `audit/plane/1063as-parent-dataset`, its accepted dependency
1063ap-storage-correction and independent review 1063ar-independent-review.
Read the candidate manifest and source lock before execution, verify exact
membership and all hashes, and repeat those checks afterwards. Never edit those
artifacts. Reports belong only in a new 1063at-independent-parent-review directory.
No NAS, SSH, PVE, guest, credentials, live decisions, Git writes, YouTrack or PR
actions are permitted. No further subagents. This is one bounded review suite.

Windows Python and WSL Ubuntu root are installed. Linux fixtures must use
`unshare --net --mount --propagation private`; Python must use `-I -B`, then repeat
with `-O`. Fixtures replace observation and mutation dispatch with an inert NAS
adapter and use only their own temporary root-private directories under /root.
Never run the wrapper's actual NAS modes. Any extra controls must be inert, kept
in the OS temporary directory and retained as readable source in report JSON.

## Suite: independent parent boundary review

1. Verify the sealed candidate and its exact AP/AR dependency payloads. Inspect
   bootstrap.py, parent_dataset.py, test_parent.py and PROCEDURE.md. Confirm that
   no operational decision, secret or actual invocation is part of the package.
2. Run test_parent.py on Windows normal/optimized and Linux/root normal/optimized.
   Expect 16 discovered tests: four portable pass and twelve explicit skips on
   Windows; all sixteen pass on Linux/root. Record commands, exits and logs.
3. Independently challenge the source/import hash gates, flat payload membership,
   strict phase/namespace scope, private root staging, interpreter/libc/boot and
   child environment binding, no-replace filesystem probe, one-shot markers,
   separate exact apply/receive decisions and normal-return-only handoff capture.
   Introduce at least one additional inert negative control at the parent
   boundary, rather than only repeating the author's assertions.
4. Check actual default adapter selection and host-wide lock path by source
   inspection. Ensure no CLI flag or packet field can select the fixture adapter,
   export, cleanup, retry, overwrite, alternate base or recovery operation.
5. Check final admission after response construction, persistence and context
   closure. Test delayed/failing handoff and misleading retained status files;
   no exception, expiry or partial file may produce accepted public output.
6. Verify unchanged accepted dependencies and candidate files after all tests.
   Report findings with source citations, reproducible controls and bounded
   ACCEPT/REVISE verdicts for staging/preflight/apply/receive. Keep export WITHHELD,
   topology DESIGN_ONLY, live authority false and actual host execution unproved.

Expectations: a reproducible report, command/result logs, source controls and
before/after hashes support every verdict. Seal the report using SHA256SUMS.json
and MANIFEST.sha256. Report files should be JSON, Markdown or logs, not executable
helpers. An ACCEPT is limited to this exact parent wrapper and inert tests; it
does not grant live operation authority or prove NAS/database service readiness.
