# RA8CI-105: 1063ak storage correction candidate

**Author validation passed. RA8CI-105 remains incomplete and UNAPPLIED.**

This candidate completes the dataset transaction/receive implementation begun in
the five preserved 1063aj drafts. It adds full stable metadata preservation,
created GUID and mount continuity, immediate decision/expiry checks, a host-wide
exclusive lock, protected command journals and independently authorized one-shot
receive. Both legacy entrypoints refuse. The renderer uses only slash-delimited
SeaweedFS list prefixes. Plans, policy, source lock and whole-package hashes are
checked for exact membership and renderer equivalence.

There is no independently accepted review or live authority here. All decisions
used in tests are explicitly inert. No operational CLI is supplied. The export
adapter refuses before transaction allocation because installed NFS/shared-client
continuity evidence is not yet implemented or accepted. The separate DB-only CT
is a design proposal with no assigned ID/IP, installable template or PVE action.

## Evidence

- Windows Python 3.12.10: 23 discovered tests, 9 applicable tests pass and 14
  Linux/root tests explicitly skip, in normal and optimized modes.
- WSL Linux/root, private network and mount namespaces: all 23 tests pass, no
  skips, in normal and optimized modes. This includes actual no-follow ancestry,
  exclusive creation, fsync ordering, descriptor fchown/fchmod, real bind-mount
  replacement refusal and lock contention between distinct runtime directories.
- Negative controls cover dataset GUID/property drift, export field/alias drift,
  prefix leakage, per-command failures, expiry between commands and during
  readback, changed package/decisions, incomplete command records, predecessor
  receipt binding, and replay/overwrite refusal.
- Repository Ruff gate: 209 Python files clean. Candidate formatting, repository
  file-size and line-citation checks pass. A whole-repository shebang check fails
  on existing shell files in this Windows checkout, including executable-bit and
  privileged-branch findings. Those files are unchanged; no whole `just check`
  pass is claimed. Go behavior is unchanged and no Go suite was run.
- All 117 named predecessor files remain byte-exact: 73 package files, 39 review
  files and 5 partial correction files. Both historical package seals verify.
  The historical full external verifier fails its recorded source-HEAD check
  because the referenced checkout has moved since sealing. It was not reset.
  Byte preservation does not establish current live state or current capacity.

The source hashes in test-evidence.json bind the tested Python runtime. Its
tested manifest precedes the final evidence refresh; final sealing changes the
report/manifest surface, not those runtime bytes. The final MANIFEST.sha256 seals
the whole delivery. verify_package.py checks that final seal and source map.

## Exact remaining gates

1. Independent exact-package dataset review; no self-issued ACCEPT.
2. Separately reviewed parent staging/wrapper and fresh NAS schema, identity,
   capacity, ownership and collision admission before one dataset apply/receive.
3. A separately reviewed installed NFS/client-continuity adapter and concrete
   shared-reload acceptance before any export transaction.
4. DB-only CT/pinned-stack durability and protocol pilot, new scoped custody/PKI,
   failure notification and real SQL restore before convergence/readiness.
5. API, board-agent and actual board-job acceptance; timers retain separate gates.

No NAS/PVE/dev/guest contact, production storage write, state import, key creation,
service change, backup change, timer activation, or old-artifact edit occurred.
Local fixture-owned files, mounts and ownership changes are test evidence only.
No issue comments, PR comments, merges, closures or remote branch changes were made.

See PROCEDURE.md for the reviewable handoff and PR-AUDIT.md for both open PRs.
